"""The prototype weaknesses documented in docs/CASE_STUDY.md, demonstrated as tests."""

from sealed import prototype_attack as proto


def test_eavesdropper_recovers_plaintext_from_the_wire():
    capture, agreed = proto.simulate("the code is 4512", initiator_secret=17, responder_secret=11)
    assert agreed
    key, plaintext, attempts = proto.crack(capture)
    assert plaintext == "the code is 4512" and attempts <= 23


def test_prototype_key_space_is_23_values():
    publics = {proto.proto_public(s) for s in range(10_000)}
    assert publics <= set(range(23))


def test_prototype_peers_usually_disagree_on_the_key():
    assert proto.mismatch_rate(200) > 0.5
    _, agreed = proto.simulate("x", initiator_secret=1234, responder_secret=987)
    assert not agreed


def test_prototype_integrity_key_is_all_zero_so_messages_can_be_forged():
    assert proto.mac_key_is_zero()
    forged = proto.forge("transfer approved", key=8)
    capture = proto.Capture("mallory", 0, 0, forged)
    assert proto.crack(capture)[1] == "transfer approved"
