"""boot() ran once. One RPC failure at start left the signer answering 503 boot_reconciliation
to every debit until someone restarted it (audit of 25 December 2026)."""
from __future__ import annotations

import threading

from escrow_signer.chainio import RpcUnavailable
from escrow_signer.ledger import Ledger
from escrow_signer.policy import BOOT_RETRYABLE, PolicySigner, run_boot_retries

from conftest import FakeRpc, ZERO, make_settings


def _signer(clock, tmp_path):
    db = str(tmp_path / "signer.db")
    rpc = FakeRpc(clock=clock, hot_address=ZERO)
    return PolicySigner(make_settings(db), Ledger(db, clock=clock), rpc, clock=clock), rpc


def test_a_boot_that_found_the_chain_unreachable_is_tried_again_until_it_answers(clock, tmp_path):
    signer, rpc = _signer(clock, tmp_path)
    answers = {"left": 3}
    real = rpc.transaction_count

    def flaky(address, block="pending"):
        if answers["left"] > 0:
            answers["left"] -= 1
            raise RpcUnavailable("403 for a few seconds")
        return real(address, block)

    rpc.transaction_count = flaky
    signer.boot()
    assert not signer.ready and signer.not_ready_reason in BOOT_RETRYABLE

    naps = []
    assert run_boot_retries(signer, threading.RLock(), interval_s=15, sleep=naps.append) is True
    assert signer.ready and signer.not_ready_reason == ""
    assert naps == [15, 15, 15], "one wait before each new attempt, none after it is ready"


def test_a_refusal_that_needs_a_person_is_not_retried(clock, tmp_path):
    signer, _rpc = _signer(clock, tmp_path)
    signer.ready, signer.not_ready_reason = False, "ledger_chain_mismatch"
    calls = []
    signer.boot = lambda: calls.append(1)
    assert run_boot_retries(signer, threading.RLock(), sleep=lambda s: None) is False
    assert calls == []


def test_a_ready_signer_and_a_stop_request_end_the_loop(clock, tmp_path):
    signer, _rpc = _signer(clock, tmp_path)
    signer.boot()
    assert signer.ready
    assert run_boot_retries(signer, threading.RLock(), sleep=lambda s: (_ for _ in ()).throw(AssertionError)) is True
    signer.ready, signer.not_ready_reason = False, "boot_reconciliation"
    stop = threading.Event()
    stop.set()
    assert run_boot_retries(signer, threading.RLock(), stop=stop, sleep=lambda s: None) is False
