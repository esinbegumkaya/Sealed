"""Property-based tests: the relay's parser and the session layer never crash on hostile input."""

import json
import string

from hypothesis import given, settings
from hypothesis import strategies as st

from sealed import crypto, protocol, session

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=50),
    lambda children: st.lists(children, max_size=5) | st.dictionaries(st.text(max_size=10), children, max_size=5),
    max_leaves=20,
)
b64ish = st.text(alphabet=string.ascii_letters + string.digits + "-_=+/ ", max_size=120)


@settings(max_examples=400, deadline=None)
@given(st.dictionaries(st.sampled_from(["type", "to", "id", "user", "identity", "sig", "envelope", "x"]), json_values, max_size=6))
def test_client_frame_validation_only_raises_protocol_errors(obj):
    raw = json.dumps(obj)
    try:
        protocol.client_frame(protocol.parse(raw))
    except protocol.ProtocolError:
        pass


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=300))
def test_parse_survives_arbitrary_bytes(data):
    try:
        protocol.parse(data)
    except protocol.ProtocolError:
        pass


_alice, _bob = crypto.Identity.generate(), crypto.Identity.generate()
_pending, _hs1 = session.initiate(_alice, _bob.public)
_bob_session, _hs2 = session.respond(_bob, _alice.public, _hs1)


@settings(max_examples=400, deadline=None)
@given(
    st.fixed_dictionaries(
        {
            "kind": st.just("msg"),
            "sid": b64ish,
            "n": st.integers(-5, 2**40) | st.booleans() | st.text(max_size=3),
            "iv": b64ish,
            "ct": b64ish,
        }
    )
)
def test_decrypt_rejects_garbage_with_session_errors(envelope):
    try:
        _bob_session.decrypt(envelope)
    except session.SessionError:
        pass
    assert _bob_session.recv_n == 0


@settings(max_examples=200, deadline=None)
@given(st.fixed_dictionaries({"kind": st.just("hs1"), "eph": b64ish, "sig": b64ish}))
def test_respond_rejects_garbage_handshakes(envelope):
    try:
        session.respond(_bob, _alice.public, envelope)
    except session.SessionError:
        pass
