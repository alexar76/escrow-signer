"""The decision. Ordered, single-purpose, and hostile to its own caller by construction.

Every rule below can only refuse. The service signs exactly one shape of transaction — a
canonical ``debitChannel`` on one pinned escrow on one pinned chain — and the authority for
the *amount* is the depositor's EIP-712 signature, re-verified here against channel state
this process read itself.

One deliberate departure from the written spec, with its reason: the idempotency lookup runs
BEFORE the chain reads rather than after them. The spec's phase order would meet a
legitimate replay (our own transaction, already mined) at the ``usedReceipts`` check and
refuse it ``receipt_already_used``, which is precisely the answer that leaves the hub's row
unresolved and invites another pass. A replay must be answered with the hash we actually
broadcast, so the lookup comes first.
"""

from __future__ import annotations

import hmac
import json
import logging
import time
from dataclasses import dataclass, field

from eth_account import Account
from eth_utils import keccak

from escrow_signer import calldata as cd
from escrow_signer import config as cfg
from escrow_signer import eip712
from escrow_signer.chainio import Channel, Reverted, RpcPool, RpcUnavailable
from escrow_signer.ledger import CapBreach, ClockRegression, Ledger, LedgerUnavailable

log = logging.getLogger("escrow_signer")

#: The ledger's channel_id for proceeds sweeps — not a channel, a label no 32-byte id can equal.
SWEEP_CHANNEL = "sweep:proceeds"
#: Age at which a missing sweep receipt also triggers a check of the mined account nonce.
SWEEP_GIVE_UP_S = 86_400

ALARM_CODES = frozenset({
    "selector_not_allowed", "to_not_escrow", "value_not_zero", "wrong_chain",
    "receipt_id_tuple_conflict", "hub_gas_anomalous", "clock_regression",
    "ledger_chain_mismatch",
})


@dataclass
class Decision:
    status: int
    body: dict
    reason_code: str = ""
    receipt_id: str = ""
    channel_id: str = ""
    amount_units: int = 0
    digest16: str = ""
    tx_hash: str = ""
    decision: str = "refused"

    @property
    def alarm(self) -> bool:
        return self.reason_code in ALARM_CODES


def _refuse(status: int, reason: str, **extra) -> Decision:
    body = {"error": reason}
    body.update({k: v for k, v in extra.items() if k in ("retry_after_s", "detail")})
    return Decision(status=status, body=body, reason_code=reason,
                    receipt_id=extra.get("receipt_id", ""), channel_id=extra.get("channel_id", ""),
                    amount_units=extra.get("amount_units", 0),
                    digest16=extra.get("digest16", ""))


def _debit_deadline(channel: Channel) -> int:
    """The last second debitChannel is accepted; expireChannel only works after it."""
    window = cfg.ESCROW_V2_SETTLE_WINDOW_S if getattr(channel, "v2", False) else 0
    return int(channel.expires_at) + window


def _receipt_fee(receipt: dict) -> int | None:
    try:
        gas = int(receipt["gasUsed"], 16)
        price = int(receipt["effectiveGasPrice"], 16)
    except (KeyError, TypeError, ValueError):
        return None
    fee = gas * price
    return fee if gas >= 0 and price >= 0 and fee < 2**63 else None


def _channel_bytes(ledger_channel_id: str) -> bytes | None:
    """A ledger row's channel as 32 bytes; None for labels such as SWEEP_CHANNEL."""
    raw = ledger_channel_id or ""
    if len(raw) != 66 or not raw.startswith("0x"):
        return None
    try:
        return bytes.fromhex(raw[2:])
    except ValueError:
        return None


class PolicySigner:
    """Holds the key, the ledger and its own chain view. One in-flight signature at a time."""

    ENVELOPE_KEYS = frozenset({"to", "data", "chainId", "gas", "value"})

    def __init__(self, settings: cfg.Settings, ledger: Ledger, rpc: RpcPool, *, clock=time.time):
        self.s = settings
        self.ledger = ledger
        self.rpc = rpc
        self._clock = clock
        self.account = Account.from_key(settings.private_key)
        self.address = self.account.address
        self.ready = False
        self.not_ready_reason = "boot_reconciliation"
        self._chain_ok_until = 0.0
        self._separator = eip712.domain_separator(cfg.CHAIN_ID, cfg.ESCROW)

    # ── boot ──────────────────────────────────────────────────────────────────────

    def boot(self) -> None:
        """R26 — refuse everything until the books verify, chain agrees and rows are classified."""
        self.ready = False
        try:
            self.ledger.verify_chains()
        except LedgerUnavailable as exc:
            self.not_ready_reason = "ledger_chain_mismatch"
            log.error("REFUSING TO SERVE: %s", exc)
            return
        if self.ledger.halted:
            self.not_ready_reason = "clock_regression"
            log.error("REFUSING TO SERVE: ledger halted: %s", self.ledger.halted)
            return
        try:
            self._verify_chain_identity(force=True)
            reconciled = self._reconcile()
            chain_nonce = self.rpc.transaction_count(self.address, "pending")
        except (RpcUnavailable, Reverted) as exc:
            self.not_ready_reason = "boot_reconciliation"
            log.error("REFUSING TO SERVE: chain unreachable at boot (%s)", type(exc).__name__)
            return
        live = self.ledger.unresolved()
        highest = max((r.account_nonce for r in live), default=-1)
        self.ledger.set_next_nonce(cfg.CHAIN_ID, self.address, max(chain_nonce, highest + 1))
        self.ledger.record_boot(self.address, cfg.CHAIN_ID, cfg.ESCROW,
                                json.dumps(self.s.caps.as_json()), reconciled)
        self.ledger.audit(kind="boot", decision="ready", http_status=200,
                          chain_id=cfg.CHAIN_ID, escrow=cfg.ESCROW)
        self.ready = True
        self.not_ready_reason = ""
        log.info("boot ok | address=%s next_nonce=%s live_rows=%d caps=%s unlimited=%s",
                 self.address, max(chain_nonce, highest + 1), len(live),
                 json.dumps(self.s.caps.as_json()), self.s.caps.unlimited_windows or "none")

    def _verify_chain_identity(self, *, force: bool = False) -> None:
        """R13. Cached briefly; a failure refuses every request until it passes again."""
        if not force and self._clock() < self._chain_ok_until:
            return
        chain_id = self.rpc.chain_id()
        if chain_id != cfg.CHAIN_ID:
            raise ChainUnverified(f"rpc chain_id={chain_id}")
        separator = self.rpc.domain_separator(cfg.ESCROW)
        if separator != self._separator:
            raise ChainUnverified("domain separator mismatch")
        if not self.rpc.hub_authorized(cfg.ESCROW, self.address):
            raise ChainUnverified("this key is not an authorized hub")
        if self.rpc.token_decimals(cfg.TOKEN) != cfg.TOKEN_DECIMALS:
            raise ChainUnverified("token decimals changed")
        self._chain_ok_until = self._clock() + cfg.CHAIN_CACHE_TTL_S

    def _rebroadcast(self, row, attempts: list) -> bool:
        """Send a signed row's own transaction again. True if a node accepted it.

        A broadcast that failed (every endpoint rate-limited, the hot key short of gas) left the
        row 'signed' at account nonce N with no way to send it again: only its hash was kept.
        Every later debit was signed at N+1, N+2… and queued behind the hole for every channel
        until an operator filled N by hand (audit 2026-11-11, escrow-3). The raw transaction is
        kept now (tx_attempt.raw_tx); rows signed before that have none and are left as before.
        """
        for attempt in reversed(attempts):
            raw_hex = str(attempt.get("raw_tx") or "")
            if not raw_hex or attempt.get("account_nonce") != row.account_nonce:
                continue
            try:
                self.rpc.send_raw(bytes.fromhex(raw_hex[2:] if raw_hex.startswith("0x") else raw_hex))
            except Reverted as exc:
                log.warning("rebroadcast of %s rejected: %s", attempt["tx_hash"], exc.name)
                return False
            except RpcUnavailable as exc:
                log.warning("rebroadcast of %s failed, will retry: %s", attempt["tx_hash"], str(exc)[:200])
                return False
            self.ledger.mark_broadcast(row, attempt["tx_hash"])
            log.info("reconcile: re-sent %s for receipt %s (account nonce %s)",
                     attempt["tx_hash"], row.receipt_id, row.account_nonce)
            return True
        return False

    def _reconcile(self) -> bool:
        """Classify every live row from chain evidence. Never releases on an RPC error (R24)."""
        now = int(self._clock())
        for row in self.ledger.unresolved():
            receipt_id = bytes.fromhex(row.receipt_id[2:])
            # Only a buyer debit records an escrow receipt or has a signed expiry.
            used = row.amount_units > 0 and self.rpc.receipt_used(
                cfg.ESCROW, receipt_id, channel_id=_channel_bytes(row.channel_id))
            if used:
                self.ledger.mark_mined(row)
                log.info("reconcile: receipt %s collected on chain", row.receipt_id)
                continue
            landed = False
            attempts = self.ledger.attempts_for(row.chain_id, row.escrow, row.receipt_id)
            for attempt in attempts:
                receipt = self.rpc.receipt(attempt["tx_hash"])
                if not receipt:
                    self.ledger.record_attempt_status(attempt["tx_hash"], "absent")
                    continue
                status = str(receipt.get("status", ""))
                fee = _receipt_fee(receipt)
                self.ledger.record_attempt_status(attempt["tx_hash"], status, revert_fee_wei=fee if status == "0x0" else None)
                if status == "0x1":
                    self.ledger.mark_mined(row, tx_hash=attempt["tx_hash"], fee_wei=fee or 0)
                    landed = True
                    break
                if status == "0x0":
                    if attempt["account_nonce"] != row.account_nonce:
                        continue  # this revert belongs to an earlier incarnation
                    self.ledger.mark_dead(row, "transaction reverted on chain")
                    landed = True
                    break
            if landed:
                continue
            if (row.state == "signed" and self._rebroadcast(row, attempts)
                    and (not row.amount_units or now <= row.deadline)):
                # Sent again: it may land, and it holds its account nonce so the debits signed
                # after it can mine. Past the deadline it still goes out (it reverts
                # ChannelExpired, but closes the nonce gap) and the row is released below.
                continue
            if row.state == "reserved" and not any(
                    a["account_nonce"] == row.account_nonce for a in attempts):
                # Reserved and never signed: the process stopped between the reservation and
                # the signature. (A revived row keeps the attempts of its earlier, released
                # incarnation, at older nonces.) No transaction carries this nonce, so nothing
                # can land; left
                # live, it would keep the allocator above a nonce the chain is waiting for,
                # because boot puts the next nonce past every live row. Boot runs before
                # serving and the request path holds the signing lock, so a reservation still
                # being worked on is never seen here.
                self.ledger.mark_dead(row, "never signed")
                log.warning("reconcile: row %s released, never signed", row.receipt_id)
                continue
            if row.amount_units > 0 and now > row.deadline:
                # Past the deadline the contract reverts ChannelExpired, so this debit can
                # never land: the budget it holds is free to release. Only here, and only
                # with a successful `usedReceipts` read behind it.
                self.ledger.mark_dead(row, "deadline passed before it landed")
                log.warning("reconcile: row %s released, deadline passed", row.receipt_id)
        return True

    # ── the request path ──────────────────────────────────────────────────────────

    def authorized(self, header: str) -> bool:
        """R1. Constant-time, and never logs any part of either token."""
        prefix = "Bearer "
        if not header.startswith(prefix):
            return False
        return hmac.compare_digest(header[len(prefix):].strip().encode(), self.s.token.encode())

    def handle(self, raw_body: bytes) -> Decision:
        """Everything after auth and the size cap, which the server enforces first."""
        if self.ledger.halted:
            return _refuse(503, "clock_regression")
        if not self.ready:
            return _refuse(503, self.not_ready_reason or "boot_reconciliation")

        envelope = self._parse_envelope(raw_body)
        if isinstance(envelope, Decision):
            return envelope
        to_addr, data, chain_id, gas_hint, _value = envelope
        digest16 = keccak(data).hex()[:16]

        # R27 — dispatch on the selector, and do it BEFORE any length check.
        #
        # `expireChannel` has no amount, no receipt and no depositor signature, so every
        # rule in the debit path would be reading absent fields; it takes its own road.
        # But the ordering matters for a second reason. With one allowed selector, the
        # debit decoder could check length first — deliberately, since a right-selector
        # body of the wrong length is the more interesting attack. With two allowed shapes
        # of different lengths, length-first misclassifies: a 36-byte `settleChannel`
        # attempt came back `calldata_length`, which is not in ALARM_CODES, so a deliberate
        # probe for a forbidden selector passed without raising an alarm. Its own test
        # caught that. Unknown selectors are now named as such, and the debit path keeps
        # length-first for bodies that do carry its selector.
        selector = data[0:4]
        if selector == cd.EXPIRE_SELECTOR:
            return self._handle_expire(to_addr, data, gas_hint, digest16)
        if selector != cd.DEBIT_SELECTOR:
            return _refuse(422, "selector_not_allowed", digest16=digest16)

        # R7-R12 — the calldata must be canonical before anything reads chain.
        try:
            call = cd.decode_debit(data)
            cd.check_signature_shape(call)
        except cd.CalldataError as exc:
            return _refuse(422, exc.reason_code, digest16=digest16)

        sanity = self._field_sanity(call)
        if sanity is not None:
            return _refuse(422, sanity, digest16=digest16,
                           receipt_id="0x" + call.receipt_id.hex(),
                           channel_id="0x" + call.channel_id.hex(),
                           amount_units=call.amount)

        receipt_id = "0x" + call.receipt_id.hex()
        channel_id = "0x" + call.channel_id.hex()
        common = dict(digest16=digest16, receipt_id=receipt_id, channel_id=channel_id,
                      amount_units=call.amount)

        # R18a — the hub's gas is advisory, but an absurd hint is a tamper signal, not noise.
        if gas_hint > cfg.GAS_HARD_CAP:
            return _refuse(422, "hub_gas_anomalous", **common)

        calldata_keccak = "0x" + keccak(data).hex()

        # R17 (moved ahead of the chain reads — see the module docstring).
        existing = self.ledger.get(cfg.CHAIN_ID, cfg.ESCROW, receipt_id)
        if existing is not None:
            replay = self._replay(existing, to_addr, channel_id, call, calldata_keccak, common)
            if replay is not None:
                return replay

        try:
            self._verify_chain_identity()
            channel = self.rpc.get_channel(cfg.ESCROW, call.channel_id)
            state = self._channel_state(channel, call)
            if state is not None:
                return _refuse(422, state, **common)
            if self.rpc.receipt_used(cfg.ESCROW, call.receipt_id, channel_id=call.channel_id):
                # Somebody collected this receipt. Not us — R17 already answered that case.
                return _refuse(422, "receipt_already_used", **common)
        except ChainUnverified as exc:
            log.error("chain unverified: %s", exc)
            return _refuse(503, "chain_unverified", **common)
        except Reverted as exc:
            return _refuse(422, f"simulation_reverted:{exc.name}", **common)
        except RpcUnavailable:
            return _refuse(503, "rpc_unavailable", **common)

        # R16 — the depositor's signature is the authority, and `hub` is OUR address.
        digest = eip712.debit_digest(
            separator=self._separator, channel_id=call.channel_id, hub=self.address,
            token=channel.token, amount=call.amount, receipt_id=call.receipt_id,
            nonce=channel.nonce, deadline=call.deadline)
        try:
            recovered = eip712.recover(digest, call.signature)
        except Exception:  # type only: a recovery error can carry the signature
            return _refuse(422, "signature_malformed", **common)
        if recovered.lower() != channel.depositor.lower():
            return _refuse(422, "signature_not_depositor", **common)

        # R18/R19 — our own gas estimate and our own fee, never the caller's.
        try:
            estimate = self.rpc.estimate_gas(cfg.ESCROW, data, self.address)
            base_fee = self.rpc.base_fee_wei()
        except Reverted as exc:
            return _refuse(422, f"simulation_reverted:{exc.name}", **common)
        except RpcUnavailable:
            return _refuse(503, "rpc_unavailable", **common)
        if estimate > cfg.GAS_HARD_CAP:
            return _refuse(422, "gas_estimate_over_cap", **common)
        gas_limit = min(estimate * cfg.GAS_MULTIPLIER_NUM // cfg.GAS_MULTIPLIER_DEN,
                        cfg.GAS_HARD_CAP)
        max_fee = 2 * base_fee + self.s.priority_fee_wei
        if max_fee > self.s.max_fee_wei_ceiling:
            return _refuse(503, "fee_ceiling", **common)

        # R20 — reserve before the key is touched.
        try:
            row = self.ledger.reserve(
                caps=self.s.caps, chain_id=cfg.CHAIN_ID, escrow=cfg.ESCROW,
                receipt_id=receipt_id, channel_id=channel_id, depositor=channel.depositor,
                token=channel.token.lower(), amount_units=call.amount, deadline=call.deadline,
                channel_nonce=channel.nonce, calldata_keccak=calldata_keccak,
                to_addr=to_addr.lower(), gas_limit=gas_limit, hub_gas_hint=gas_hint,
                max_fee_wei=max_fee, from_addr=self.address)
        except CapBreach as exc:
            return _refuse(429, exc.cap_name, retry_after_s=exc.retry_after_s, **common)
        except ClockRegression:
            return _refuse(503, "clock_regression", **common)
        except LedgerUnavailable as exc:
            # Name what failed. `ledger_unavailable` alone is unactionable — it is the same
            # answer for a full disk, a schema mismatch and a bug in the reserve statement,
            # and an operator cannot tell them apart from the outside. The message carries an
            # exception TYPE, never a payload, so it is safe to log.
            log.error("ledger refused the reservation: %s", exc)
            return _refuse(503, "ledger_unavailable", **common)

        # R21 — simulate the exact call from our address; a revert releases the reservation.
        try:
            self.rpc.simulate(cfg.ESCROW, data, self.address)
        except Reverted as exc:
            self.ledger.mark_dead(row, f"simulation reverted: {exc.name}")
            return _refuse(422, f"simulation_reverted:{exc.name}", **common)
        except RpcUnavailable:
            self.ledger.mark_dead(row, "simulation unavailable")
            return _refuse(503, "rpc_unavailable", **common)
        except Exception as exc:
            # Anything unnamed would leave the row reserved, holding a nonce nothing signs.
            self.ledger.mark_dead(row, f"simulation failed: {type(exc).__name__}")
            raise

        # R22/R23 — sign, record, then broadcast. The hash is knowable before the send.
        try:
            signed = self.account.sign_transaction({
                "to": cfg.ESCROW,
                "value": cfg.TX_VALUE,
                "data": "0x" + data.hex(),
                "gas": gas_limit,
                "maxFeePerGas": max_fee,
                "maxPriorityFeePerGas": self.s.priority_fee_wei,
                "nonce": row.account_nonce,
                "chainId": cfg.CHAIN_ID,
                "type": 2,
            })
        except Exception as exc:  # type only — never the payload
            self.ledger.mark_dead(row, f"signing failed: {type(exc).__name__}")
            log.error("signing failed (%s)", type(exc).__name__)
            return _refuse(500, "signing_failed", **common)
        raw = bytes(getattr(signed, "raw_transaction", None) or signed.rawTransaction)
        tx_hash = "0x" + keccak(raw).hex()
        self.ledger.mark_signed(row, tx_hash, "0x" + keccak(raw).hex(), raw_tx="0x" + raw.hex())

        try:
            broadcast_hash = self.rpc.send_raw(raw)
        except Reverted as exc:
            self.ledger.mark_dead(row, f"broadcast rejected: {exc.name}")
            return _refuse(422, f"simulation_reverted:{exc.name}", **common)
        except RpcUnavailable as exc:
            # The row stays `signed`: the transaction may yet be known to a node. R17 will
            # return this hash if it landed, and R24 releases it only past the deadline.
            log.warning("broadcast failed, row kept signed: %s", str(exc)[:200])
            return _refuse(503, "broadcast_failed", **common)
        if broadcast_hash.lower() != tx_hash.lower():
            log.warning("node returned a different hash than we computed; trusting ours")
        self.ledger.mark_broadcast(row, tx_hash)
        return Decision(status=200, body={"tx_hash": tx_hash, "replayed": False},
                        decision="signed", tx_hash=tx_hash, **common)

    # ── R27-R33: expireChannel, the one gas-only call ─────────────────────────────

    def _handle_expire(self, to_addr: str, data: bytes, gas_hint: int,
                       digest16: str) -> Decision:
        """Collect a channel the chain already owes us, past its expiry.

        Why this key is allowed to sign it at all: `expireChannel` is **permissionless** on
        chain — any funded wallet may call it — and the contract fixes the split
        (`usedAmount` to the bound hub, the remainder to the depositor) with no recipient
        and no amount anywhere in the call. The authority granted here is therefore not
        "move money"; it is "spend our own gas to trigger a transfer the contract has
        already decided". Everything below exists to make sure the gas goes on our own
        revenue and nobody else's.
        """
        try:
            call = cd.decode_expire(data)
        except cd.CalldataError as exc:
            return _refuse(422, exc.reason_code, digest16=digest16)

        channel_id = "0x" + call.channel_id.hex()
        common = dict(digest16=digest16, channel_id=channel_id, amount_units=0)

        if gas_hint > cfg.GAS_HARD_CAP:
            return _refuse(422, "hub_gas_anomalous", **common)

        calldata_keccak = "0x" + keccak(data).hex()
        # R30 — one durable key per channel, domain-separated so it can never collide with
        # a receipt id a buyer chooses. Without a key the ledger's primary key has nothing
        # to hold, and two sweeps could be handed the same account nonce.
        pseudo_receipt = "0x" + keccak(b"expireChannel|" + call.channel_id).hex()

        existing = self.ledger.get(cfg.CHAIN_ID, cfg.ESCROW, pseudo_receipt)
        if existing is not None and existing.state in ("signed", "broadcast", "mined"):
            # Already done, or in flight: answer with the hash instead of paying gas twice.
            return Decision(status=200, body={"tx_hash": existing.tx_hash, "replayed": True},
                            decision="replayed", tx_hash=existing.tx_hash,
                            receipt_id=pseudo_receipt, **common)

        try:
            self._verify_chain_identity()
            channel = self.rpc.get_channel(cfg.ESCROW, call.channel_id)
        except ChainUnverified as exc:
            log.error("chain unverified: %s", exc)
            return _refuse(503, "chain_unverified", **common)
        except Reverted as exc:
            return _refuse(422, f"simulation_reverted:{exc.name}", **common)
        except RpcUnavailable:
            return _refuse(503, "rpc_unavailable", **common)

        # R31 — spend gas only where the contract will actually pay us.
        if channel.status != 0:
            return _refuse(422, "channel_not_open", **common)
        if int(getattr(channel, "used_amount", 0) or 0) <= 0:
            # The call would succeed and pay us nothing.
            return _refuse(422, "channel_owes_nothing", **common)
        if (channel.hub or "").lower() != self.address.lower():
            # A channel bound to another hub pays THAT hub. Legal, and none of our gas.
            return _refuse(422, "channel_not_ours", **common)
        expires_at = int(getattr(channel, "expires_at", 0) or 0)
        if expires_at and self.ledger.now() <= _debit_deadline(channel):
            # Before expiry this selector reverts — only settleChannel works, and only for
            # the depositor or the bound hub. On V2 "expiry" ends SETTLE_WINDOW later.
            # Refusing here saves a wasted simulation.
            return _refuse(422, "channel_not_expired", **common)

        try:
            estimate = self.rpc.estimate_gas(cfg.ESCROW, data, self.address)
            base_fee = self.rpc.base_fee_wei()
        except Reverted as exc:
            return _refuse(422, f"simulation_reverted:{exc.name}", **common)
        except RpcUnavailable:
            return _refuse(503, "rpc_unavailable", **common)
        if estimate > cfg.GAS_HARD_CAP:
            return _refuse(422, "gas_estimate_over_cap", **common)
        gas_limit = min(estimate * cfg.GAS_MULTIPLIER_NUM // cfg.GAS_MULTIPLIER_DEN,
                        cfg.GAS_HARD_CAP)
        max_fee = 2 * base_fee + self.s.priority_fee_wei
        if max_fee > self.s.max_fee_wei_ceiling:
            return _refuse(503, "fee_ceiling", **common)

        # R32 — reserve before the key is touched, through the gas-only door: `reserve`
        # refuses a zero amount, and rightly so, since every window it guards is in tokens.
        try:
            row = self.ledger.reserve_gas_only(
                caps=self.s.caps, chain_id=cfg.CHAIN_ID, escrow=cfg.ESCROW,
                receipt_id=pseudo_receipt, channel_id=channel_id,
                calldata_keccak=calldata_keccak, to_addr=to_addr.lower(),
                gas_limit=gas_limit, max_fee_wei=max_fee, from_addr=self.address,
                max_per_24h=self.s.max_gas_only_per_24h)
        except CapBreach as exc:
            return _refuse(429, exc.cap_name, retry_after_s=exc.retry_after_s, **common)
        except ClockRegression:
            return _refuse(503, "clock_regression", **common)
        except LedgerUnavailable as exc:
            log.error("ledger refused the gas-only reservation: %s", exc)
            return _refuse(503, "ledger_unavailable", **common)

        try:
            self.rpc.simulate(cfg.ESCROW, data, self.address)
        except Reverted as exc:
            self.ledger.mark_dead(row, f"simulation reverted: {exc.name}")
            return _refuse(422, f"simulation_reverted:{exc.name}", **common)
        except RpcUnavailable:
            self.ledger.mark_dead(row, "simulation unavailable")
            return _refuse(503, "rpc_unavailable", **common)
        except Exception as exc:
            self.ledger.mark_dead(row, f"simulation failed: {type(exc).__name__}")
            raise

        # R33 — sign, record, then broadcast, exactly as the money path does.
        try:
            signed = self.account.sign_transaction({
                "to": cfg.ESCROW,
                "value": cfg.TX_VALUE,
                "data": "0x" + data.hex(),
                "gas": gas_limit,
                "maxFeePerGas": max_fee,
                "maxPriorityFeePerGas": self.s.priority_fee_wei,
                "nonce": row.account_nonce,
                "chainId": cfg.CHAIN_ID,
                "type": 2,
            })
        except Exception as exc:  # type only — never the payload
            self.ledger.mark_dead(row, f"signing failed: {type(exc).__name__}")
            log.error("signing failed (%s)", type(exc).__name__)
            return _refuse(500, "signing_failed", **common)
        raw = bytes(getattr(signed, "raw_transaction", None) or signed.rawTransaction)
        tx_hash = "0x" + keccak(raw).hex()
        self.ledger.mark_signed(row, tx_hash, tx_hash, raw_tx="0x" + raw.hex())

        try:
            self.rpc.send_raw(raw)
        except Reverted as exc:
            self.ledger.mark_dead(row, f"broadcast rejected: {exc.name}")
            return _refuse(422, f"simulation_reverted:{exc.name}", **common)
        except RpcUnavailable as exc:
            # The row stays `signed`: a node may yet know this transaction, and the replay
            # branch above will answer with its hash.
            log.warning("broadcast failed, row kept signed: %s", str(exc)[:200])
            return _refuse(503, "broadcast_failed", **common)
        self.ledger.mark_broadcast(row, tx_hash)
        return Decision(status=200, body={"tx_hash": tx_hash, "replayed": False},
                        decision="signed", tx_hash=tx_hash, receipt_id=pseudo_receipt,
                        **common)

    # ── the proceeds sweep: escrow revenue to the operator's treasury ─────────────

    def sweep_proceeds(self) -> Decision | None:
        """Move this key's own USDC to the operator's treasury (`SIGNER_SWEEP_TO`).

        Why there is anything to move: on settle and expire the escrow pays `usedAmount` to
        the channel's bound hub, and the bound hub is THIS address — so the hub's revenue
        collects on a hot key whose only job is to pay gas (1.64 USDC on 2026-10-06).

        Why this key may sign a token transfer at all, when R6 refuses anything not addressed
        to the escrow: nobody can ask for it. There is no route — the process's own timer calls
        this. The token is pinned (`cfg.TOKEN`), the recipient is the operator's configuration,
        the amount is this address's balance as read from chain a moment ago, and the call
        goes through the same nonce allocator, hash chain, fee window and gas-only daily limit
        as `expireChannel`. A second sender on this key outside the ledger would be handed
        nonces the ledger already thinks it owns: an operator's manual transfer that day left
        the next debit one nonce behind until a restart re-read the chain.

        Returns None when there was nothing to do, else the decision (also audited).
        """
        to = (self.s.sweep_to or "").strip()
        if not to or not self.ready:
            return None
        if to.lower() == self.address.lower():
            log.error("sweep refused: SIGNER_SWEEP_TO is this key's own address")
            return None
        common = dict(channel_id=SWEEP_CHANNEL, amount_units=0)

        # One sweep in flight at a time: settle the last one from chain evidence first.
        for row in self.ledger.unresolved():
            if row.channel_id == SWEEP_CHANNEL and not self._settle_sweep_row(row):
                return None

        try:
            self._verify_chain_identity()
            balance = self.rpc.token_balance(cfg.TOKEN, self.address)
        except ChainUnverified as exc:
            log.error("sweep: chain unverified: %s", exc)
            return self._audit_sweep(_refuse(503, "chain_unverified", **common))
        except (RpcUnavailable, Reverted):
            log.warning("sweep: balance unreadable, skipped")
            return None
        if balance < self.s.sweep_min_units:
            return None

        common["amount_units"] = balance
        data = cd.encode_transfer(to, balance)
        # Everything that can refuse runs BEFORE the reservation, so a refusal never takes a
        # nonce at all (`mark_dead` gives an unsigned one back, but only while it is the
        # newest). `eth_estimateGas` executes the transfer, so it is the simulation.
        try:
            estimate = self.rpc.estimate_gas(cfg.TOKEN, data, self.address)
            base_fee = self.rpc.base_fee_wei()
        except Reverted as exc:
            return self._audit_sweep(_refuse(422, f"simulation_reverted:{exc.name}", **common))
        except RpcUnavailable:
            return None
        if estimate > cfg.GAS_HARD_CAP:
            return self._audit_sweep(_refuse(422, "gas_estimate_over_cap", **common))
        gas_limit = min(estimate * cfg.GAS_MULTIPLIER_NUM // cfg.GAS_MULTIPLIER_DEN,
                        cfg.GAS_HARD_CAP)
        max_fee = 2 * base_fee + self.s.priority_fee_wei
        if max_fee > self.s.max_fee_wei_ceiling:
            return self._audit_sweep(_refuse(503, "fee_ceiling", **common))

        # A fresh durable key per sweep, domain-separated from receipts and from expiries.
        now = self.ledger.now()
        pseudo_receipt = "0x" + keccak(
            b"sweepProceeds|" + bytes.fromhex(to[2:]) + now.to_bytes(8, "big")
            + balance.to_bytes(32, "big")).hex()
        common["receipt_id"] = pseudo_receipt
        try:
            row = self.ledger.reserve_gas_only(
                caps=self.s.caps, chain_id=cfg.CHAIN_ID, escrow=cfg.ESCROW,
                receipt_id=pseudo_receipt, channel_id=SWEEP_CHANNEL,
                calldata_keccak="0x" + keccak(data).hex(), to_addr=cfg.TOKEN.lower(),
                gas_limit=gas_limit, max_fee_wei=max_fee, from_addr=self.address,
                max_per_24h=self.s.max_gas_only_per_24h)
        except CapBreach as exc:
            return self._audit_sweep(_refuse(429, exc.cap_name, **common))
        except ClockRegression:
            return self._audit_sweep(_refuse(503, "clock_regression", **common))
        except LedgerUnavailable as exc:
            log.error("ledger refused the sweep reservation: %s", exc)
            return self._audit_sweep(_refuse(503, "ledger_unavailable", **common))

        try:
            signed = self.account.sign_transaction({
                "to": cfg.TOKEN,
                "value": 0,
                "data": "0x" + data.hex(),
                "gas": gas_limit,
                "maxFeePerGas": max_fee,
                "maxPriorityFeePerGas": self.s.priority_fee_wei,
                "nonce": row.account_nonce,
                "chainId": cfg.CHAIN_ID,
                "type": 2,
            })
        except Exception as exc:  # type only — never the payload
            self.ledger.mark_dead(row, f"signing failed: {type(exc).__name__}")
            return self._audit_sweep(_refuse(500, "signing_failed", **common))
        raw = bytes(getattr(signed, "raw_transaction", None) or signed.rawTransaction)
        tx_hash = "0x" + keccak(raw).hex()
        self.ledger.mark_signed(row, tx_hash, tx_hash, raw_tx="0x" + raw.hex())
        try:
            self.rpc.send_raw(raw)
        except Reverted as exc:
            self.ledger.mark_dead(row, f"broadcast rejected: {exc.name}")
            return self._audit_sweep(_refuse(422, f"simulation_reverted:{exc.name}", **common))
        except RpcUnavailable as exc:
            # The row stays `signed`; the next cycle settles it from chain before anything new.
            log.warning("sweep broadcast failed, row kept signed: %s", str(exc)[:200])
            return None
        self.ledger.mark_broadcast(row, tx_hash)
        log.warning("sweep: %d units of USDC to %s, tx %s", balance, to, tx_hash)
        return self._audit_sweep(Decision(
            status=200, body={"tx_hash": tx_hash, "amount_units": balance, "to": to},
            decision="signed", tx_hash=tx_hash, receipt_id=pseudo_receipt,
            channel_id=SWEEP_CHANNEL, amount_units=balance))

    def _settle_sweep_row(self, row) -> bool:
        """True once the previous sweep is resolved (mined or dead); False while in flight."""
        attempts = self.ledger.attempts_for(row.chain_id, row.escrow, row.receipt_id)
        for attempt in attempts:
            try:
                receipt = self.rpc.receipt(attempt["tx_hash"])
            except RpcUnavailable:
                return False
            if not receipt:
                continue
            status = str(receipt.get("status", ""))
            fee = _receipt_fee(receipt)
            self.ledger.record_attempt_status(attempt["tx_hash"], status, revert_fee_wei=fee if status == "0x0" else None)
            if status == "0x1":
                self.ledger.mark_mined(row, tx_hash=attempt["tx_hash"], fee_wei=fee or 0)
                return True
            if status == "0x0":
                if attempt["account_nonce"] != row.account_nonce:
                    continue
                self.ledger.mark_dead(row, "sweep reverted on chain")
                return True
        if row.state == "reserved":
            self.ledger.mark_dead(row, "sweep never signed")
            return True
        if self.ledger.now() - row.ts > SWEEP_GIVE_UP_S:
            # An ERC-20 transfer has no deadline. Release only once its nonce is spent
            # in a block, so the signed transaction can no longer land later.
            try:
                consumed = self.rpc.transaction_count(self.address, "latest") > row.account_nonce
            except RpcUnavailable:
                return False
            if consumed:
                self.ledger.mark_dead(row, "sweep nonce already consumed")
                return True
        if row.state == "signed":
            self._rebroadcast(row, attempts)
        return False

    def _audit_sweep(self, decision: Decision) -> Decision:
        self.ledger.audit(kind="sweep", decision=decision.decision, http_status=decision.status,
                          reason_code=decision.reason_code, chain_id=cfg.CHAIN_ID,
                          escrow=cfg.ESCROW, receipt_id=decision.receipt_id,
                          channel_id=SWEEP_CHANNEL, amount_units=decision.amount_units,
                          tx_hash=decision.tx_hash)
        return decision

    # ── helpers ───────────────────────────────────────────────────────────────────

    def _parse_envelope(self, raw_body: bytes):
        """R3 (shape), R4 (value == 0), R5 (chain id), R6 (to == escrow).

        Returns the parsed tuple, or a Decision that refuses. R4 is the rule that removes
        "sign a plain ETH transfer" from the surface entirely, and R6 rejects an absent or
        empty `to` explicitly because several signing libraries serialise that as a contract
        creation.
        """
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            return _refuse(400, "malformed_json")
        if not isinstance(payload, dict) or set(payload) != {"transaction"}:
            return _refuse(400, "envelope_invalid")
        tx = payload["transaction"]
        if not isinstance(tx, dict) or set(tx) != self.ENVELOPE_KEYS:
            return _refuse(400, "envelope_invalid")
        # bool is a subclass of int in Python; a JSON `true` must not pass as 1.
        for key in ("chainId", "gas", "value"):
            if not isinstance(tx[key], int) or isinstance(tx[key], bool):
                return _refuse(400, "envelope_invalid")
        if tx["value"] != cfg.TX_VALUE:
            return _refuse(422, "value_not_zero")
        if tx["chainId"] != cfg.CHAIN_ID:
            return _refuse(422, "wrong_chain")
        to_addr = tx["to"]
        if not isinstance(to_addr, str) or len(to_addr) != 42 or not to_addr.startswith("0x"):
            return _refuse(422, "to_not_escrow")
        try:
            raw_to = bytes.fromhex(to_addr[2:])
        except ValueError:
            return _refuse(422, "to_not_escrow")
        if len(raw_to) != 20 or raw_to != bytes.fromhex(cfg.ESCROW[2:]):
            return _refuse(422, "to_not_escrow")
        try:
            data = cd.parse_hex_bytes(tx["data"], reason="calldata_length")
        except cd.CalldataError as exc:
            return _refuse(422, exc.reason_code)
        if tx["gas"] <= 0:
            return _refuse(400, "envelope_invalid")
        return to_addr, data, tx["chainId"], tx["gas"], tx["value"]

    def _field_sanity(self, call: cd.DebitCall):
        """R11. The bands the contract does not have, and the ones it does."""
        now = int(self._clock())
        if call.amount < cfg.MIN_AMOUNT_UNITS or call.amount > cfg.MAX_AMOUNT_UNITS:
            return "amount_out_of_band"
        if call.amount % cfg.CENT_UNITS != 0:
            return "amount_out_of_band"
        if call.receipt_id == bytes(32):
            return "receipt_id_zero"
        if call.channel_id == bytes(32):
            return "channel_id_zero"
        if call.deadline < now + cfg.MIN_DEADLINE_SKEW_S:
            return "deadline_out_of_band"
        if call.deadline > now + cfg.MAX_DEADLINE_TTL_S:
            return "deadline_out_of_band"
        return None

    def _channel_state(self, channel: Channel, call: cd.DebitCall):
        """R14. Everything about the channel, read from chain."""
        now = int(self._clock())
        if not channel.exists:
            return "channel_not_found"
        if not channel.is_open:
            return "channel_not_open"
        if _debit_deadline(channel) <= now + cfg.CHANNEL_MIN_REMAINING_S:
            return "channel_expiring"
        if channel.balance < call.amount:
            return "insufficient_balance"
        if channel.token.lower() != cfg.TOKEN.lower():
            return "token_not_allowed"
        if int(channel.hub, 16) != 0 and channel.hub.lower() != self.address.lower():
            return "channel_bound_elsewhere"
        return None

    def _replay(self, row, to_addr: str, channel_id: str, call: cd.DebitCall,
                calldata_keccak: str, common: dict):
        """R17. The same receipt id means the same debit — or a conflict, never a top-up."""
        same = row.semantic_tuple() == (
            to_addr.lower(), channel_id, call.amount, "0x" + call.receipt_id.hex(),
            calldata_keccak)
        if not same:
            log.error("ALARM receipt_id_tuple_conflict receipt=%s stored_amount=%s asked=%s",
                      row.receipt_id, row.amount_units, call.amount)
            return _refuse(422, "receipt_id_tuple_conflict", **common)
        if row.state == "superseded":
            return _refuse(422, "superseded", **common)
        if row.state in ("broadcast", "mined") and row.tx_hash:
            return Decision(status=200, body={"tx_hash": row.tx_hash, "replayed": True},
                            decision="replayed", tx_hash=row.tx_hash, **common)
        if row.state in ("reserved", "signed"):
            try:
                self._reconcile()
            except (RpcUnavailable, Reverted):
                return _refuse(409, "reserved_unresolved", **common)
            fresh = self.ledger.get(row.chain_id, row.escrow, row.receipt_id)
            if fresh and fresh.state in ("mined", "broadcast") and fresh.tx_hash:
                # "broadcast": reconciliation just sent the stored transaction again; the hub
                # gets its hash and confirms it like any other submission.
                return Decision(status=200, body={"tx_hash": fresh.tx_hash, "replayed": True},
                                decision="replayed", tx_hash=fresh.tx_hash, **common)
            if fresh and fresh.state == "dead":
                return None  # released and provably unlandable — treat as new work
            return _refuse(409, "reserved_unresolved", **common)
        return None  # dead → new work


class ChainUnverified(RuntimeError):
    """The chain does not look like the one this service was pinned to."""


#: Reasons a boot refused that the next attempt can clear. The others (a ledger whose chain of
#: records does not verify, a clock that went back) need a person.
BOOT_RETRYABLE = ("boot_reconciliation",)


def run_boot_retries(signer: PolicySigner, lock, *, interval_s: int = 15, stop=None,
                     sleep=time.sleep) -> bool:
    """Boot again until the chain answers. Returns True once the signer is ready.

    boot() ran once at start. An RPC endpoint that answered 403 or timed out for a few seconds
    while the container restarted left the service answering 503 boot_reconciliation to every
    debit for good: nothing called boot() again, and the restart policy acts only on exit.
    Debits stayed unsigned past their buyer-signed deadlines, and those calls were served
    without being collected. Same lock as the request path, so a boot and a debit never
    interleave.
    """
    while not signer.ready and signer.not_ready_reason in BOOT_RETRYABLE:
        if stop is not None and stop.is_set():
            return False
        sleep(interval_s)
        try:
            with lock:
                if not signer.ready:
                    signer.boot()
        except Exception:  # noqa: BLE001 - the loop must outlive one bad attempt
            log.exception("boot retry failed")
    if signer.ready:
        log.info("boot retry: the signer is ready")
    return signer.ready


def run_sweeps(signer: PolicySigner, lock, *, interval_s: int, first_delay_s: int = 300,
               stop=None, sleep=time.sleep) -> None:
    """The sweep's only trigger: this loop, inside the signer's own process.

    Waits a few minutes after boot (boot reconciliation and the first requests go first),
    then sweeps once per interval. Errors are logged and the loop goes on: a sweep that does
    not happen costs nothing, a signer that dies costs every debit.
    """
    sleep(first_delay_s)
    while stop is None or not stop.is_set():
        try:
            with lock:
                # Reconcile first: it re-sends signed transactions whose broadcast failed, so
                # a nonce hole closes on its own instead of waiting for a hub to retry the
                # same receipt (audit 2026-11-11, escrow-3).
                try:
                    signer._reconcile()
                except (RpcUnavailable, Reverted) as exc:
                    log.warning("reconcile before the sweep skipped: %s", type(exc).__name__)
                signer.sweep_proceeds()
        except Exception:  # noqa: BLE001 - the loop must outlive one bad cycle
            log.exception("sweep cycle failed")
        sleep(interval_s)
