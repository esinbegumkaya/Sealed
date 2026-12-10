"""Handshake, ratchet and the attacks the session layer must reject."""

import pytest

from sealed import crypto, session
from sealed.encoding import b64d, b64e


def pair():
    alice, bob = crypto.Identity.generate(), crypto.Identity.generate()
    pending, hs1 = session.initiate(alice, bob.public)
    bob_s, hs2 = session.respond(bob, alice.public, hs1)
    alice_s = session.complete(alice, pending, hs2)
    return alice, bob, alice_s, bob_s


def flip(b64: str, index: int = 0) -> str:
    data = bytearray(b64d(b64))
    data[index] ^= 0x01
    return b64e(bytes(data))


def test_both_sides_derive_the_same_session():
    _, _, a, b = pair()
    assert a.session_id == b.session_id
    assert a.send_chain == b.recv_chain and a.recv_chain == b.send_chain


def test_messages_round_trip_in_both_directions():
    _, _, a, b = pair()
    for i in range(5):
        assert b.decrypt(a.encrypt(f"hello {i}")) == f"hello {i}"
        assert a.decrypt(b.encrypt(f"reply {i} — ü ç ş 🔐")) == f"reply {i} — ü ç ş 🔐"


def test_every_message_uses_a_new_key_and_iv():
    _, _, a, _ = pair()
    e1, e2 = a.encrypt("same text"), a.encrypt("same text")
    assert e1["ct"] != e2["ct"] and e1["iv"] != e2["iv"] and (e1["n"], e2["n"]) == (0, 1)


def test_tampered_ciphertext_is_rejected_and_state_is_unchanged():
    _, _, a, b = pair()
    env = a.encrypt("transfer 10 TL")
    forged = {**env, "ct": flip(env["ct"], 3)}
    with pytest.raises(session.SessionError) as err:
        b.decrypt(forged)
    assert err.value.code == "auth_failed"
    assert b.recv_n == 0
    assert b.decrypt(env) == "transfer 10 TL"


@pytest.mark.parametrize("field", ["iv", "sid", "n"])
def test_tampered_header_is_rejected(field):
    _, _, a, b = pair()
    env = a.encrypt("hi")
    forged = dict(env)
    if field == "n":
        forged["n"] = 1
    elif field == "iv":
        forged["iv"] = flip(env["iv"])
    else:
        forged["sid"] = flip(env["sid"])
    with pytest.raises(session.SessionError):
        b.decrypt(forged)


def test_replay_is_rejected():
    _, _, a, b = pair()
    env = a.encrypt("pay once")
    assert b.decrypt(env) == "pay once"
    with pytest.raises(session.SessionError) as err:
        b.decrypt(env)
    assert err.value.code == "replay"


def test_out_of_order_delivery_within_the_window():
    _, _, a, b = pair()
    envs = [a.encrypt(f"m{i}") for i in range(4)]
    assert b.decrypt(envs[2]) == "m2"
    assert b.decrypt(envs[0]) == "m0"
    assert b.decrypt(envs[3]) == "m3"
    assert b.decrypt(envs[1]) == "m1"
    with pytest.raises(session.SessionError):
        b.decrypt(envs[1])


def test_counter_jump_beyond_window_is_rejected():
    _, _, a, b = pair()
    for _ in range(session.MAX_SKIP + 1):
        a.encrypt("x")
    with pytest.raises(session.SessionError) as err:
        b.decrypt(a.encrypt("far"))
    assert err.value.code == "too_far"


def test_reflection_attack_is_rejected():
    # Bouncing Alice's own message back to her must fail: the AAD binds the direction.
    _, _, a, _ = pair()
    env = a.encrypt("to bob")
    with pytest.raises(session.SessionError):
        a.decrypt(env)


def test_mitm_with_own_ephemeral_key_fails_signature():
    alice, bob = crypto.Identity.generate(), crypto.Identity.generate()
    _, hs1 = session.initiate(alice, bob.public)
    mallory = crypto.Ephemeral.generate()
    hs1["eph"] = b64e(mallory.public)  # relay swaps in its own key, keeps Alice's signature
    with pytest.raises(session.SessionError) as err:
        session.respond(bob, alice.public, hs1)
    assert err.value.code == "bad_signature"


def test_mitm_with_own_identity_is_visible_in_the_safety_number():
    alice, bob, mallory = (crypto.Identity.generate() for _ in range(3))
    # A malicious directory tells Alice that Mallory's key is Bob's. The handshake "works",
    # but the safety numbers Alice and Bob compare out of band differ.
    assert crypto.safety_number(alice.public, mallory.public) != crypto.safety_number(alice.public, bob.public)
    assert crypto.safety_number(alice.public, bob.public) == crypto.safety_number(bob.public, alice.public)


def test_handshake_signed_by_someone_else_is_rejected():
    alice, bob, eve = (crypto.Identity.generate() for _ in range(3))
    _, hs1 = session.initiate(eve, bob.public)
    with pytest.raises(session.SessionError):
        session.respond(bob, alice.public, hs1)


def test_low_order_ephemeral_key_is_rejected():
    alice, bob = crypto.Identity.generate(), crypto.Identity.generate()
    zero = bytes(32)
    hs1 = {"kind": "hs1", "eph": b64e(zero), "sig": b64e(alice.sign(crypto.hs1_message(alice.public, bob.public, zero)))}
    with pytest.raises(session.SessionError) as err:
        session.respond(bob, alice.public, hs1)
    assert err.value.code == "bad_key"


def test_forward_secrecy_old_keys_cannot_be_recomputed_from_current_chain():
    _, _, a, b = pair()
    first = a.encrypt("secret 1")
    b.decrypt(first)
    # An attacker who steals Bob's current state cannot open the earlier message.
    stolen = session.Session(b.my_id, b.peer_id, b.session_id, b.send_chain, b.recv_chain, recv_n=0)
    with pytest.raises(session.SessionError):
        stolen.decrypt(first)


def test_message_size_limit():
    _, _, a, _ = pair()
    with pytest.raises(session.SessionError) as err:
        a.encrypt("x" * (session.MAX_PLAINTEXT + 1))
    assert err.value.code == "too_long"


def test_safety_number_format():
    number = crypto.safety_number(crypto.Identity.generate().public, crypto.Identity.generate().public)
    groups = number.split(" ")
    assert len(groups) == 12 and all(len(g) == 5 and g.isdigit() for g in groups)
