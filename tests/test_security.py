import json

import pytest

from v2i_preempt.attacks import CASES, run_case
from v2i_preempt.messages import Action, Approach, SecuredMessage
from v2i_preempt.pki import Role, verify_certificate_signature
from v2i_preempt.rsu import AuditLog
from v2i_preempt.world import INTERSECTION_ID, build_world


@pytest.mark.parametrize("case", CASES, ids=[c.key for c in CASES])
def test_attack_catalogue(case):
    outcome = run_case(case)
    assert outcome.passed, (case.key, outcome.reasons[:5], outcome.preempted)


def test_certificate_chain_valid():
    w = build_world()
    obu = w.enroll("AMB-01", Role.AMBULANCE)
    assert verify_certificate_signature(obu.certificate, w.ca.root_certificate)


def test_signature_binds_signer_certificate():
    """A valid signature cannot be moved under another certificate."""
    w = build_world()
    a = w.enroll("AMB-01", Role.AMBULANCE)
    b = w.enroll("AMB-02", Role.AMBULANCE)
    raw = a.build_request(INTERSECTION_ID, Approach.N, 200, 15, w.now())
    d = json.loads(raw)
    d["signer"] = b.certificate.to_dict()
    msg = SecuredMessage.from_bytes(json.dumps(d).encode())
    assert not msg.verify_signature()


def test_only_owner_can_cancel():
    w = build_world()
    a = w.enroll("AMB-01", Role.AMBULANCE)
    b = w.enroll("AMB-02", Role.AMBULANCE)
    w.rsu.handle(a.build_request(INTERSECTION_ID, Approach.N, 200, 15, w.now()), w.now())
    assert len(w.controller.requests) == 1
    # B sends a cancel with A's request_id
    b.request_id = a.request_id
    w.rsu.handle(b.build_request(INTERSECTION_ID, Approach.N, 0, 15, w.now(), Action.CANCEL), w.now())
    assert len(w.controller.requests) == 1
    w.rsu.handle(a.build_request(INTERSECTION_ID, Approach.N, 0, 15, w.now(), Action.CANCEL), w.now())
    assert len(w.controller.requests) == 0


def test_vehicle_rejects_forged_rsu_response():
    w = build_world()
    a = w.enroll("AMB-01", Role.AMBULANCE)
    resp = w.rsu.handle(a.build_request(INTERSECTION_ID, Approach.N, 200, 15, w.now()), w.now())
    assert a.check_response(resp, INTERSECTION_ID).status.value == "granted"
    d = json.loads(resp)
    d["payload"]["status"] = "rejected"
    assert a.check_response(json.dumps(d).encode(), INTERSECTION_ID) is None
    # An ambulance certificate cannot impersonate an RSU
    fake = SecuredMessage.sign("ssm", json.loads(resp)["payload"], a.certificate, a.key).to_bytes()
    assert a.check_response(fake, INTERSECTION_ID) is None


def test_audit_log_tamper_evident():
    log = AuditLog()
    for i in range(5):
        log.append({"t": i, "result": "granted"})
    assert log.verify_chain()
    log.entries[2]["result"] = "rejected"
    assert not log.verify_chain()


def test_crl_with_bad_signature_is_ignored():
    w = build_world()
    a = w.enroll("AMB-01", Role.AMBULANCE)
    w.ca.revoke(a.certificate)
    crl = w.ca.crl(w.now())
    crl.signature = bytes(len(crl.signature))
    assert not w.rsu.verifier.update_crl(crl)
    res = w.rsu.verifier.verify(a.build_request(INTERSECTION_ID, Approach.N, 200, 15, w.now()), w.now())
    assert res.ok


def test_per_vehicle_rate_limit():
    w = build_world()
    a = w.enroll("AMB-01", Role.AMBULANCE)
    now = w.now()
    reasons = [
        w.rsu.verifier.verify(a.build_request(INTERSECTION_ID, Approach.N, 200, 15, now), now).reason
        for _ in range(15)
    ]
    assert reasons[:10] == [None] * 10
    assert all(r is not None and r.value == "rate_limited" for r in reasons[10:])
