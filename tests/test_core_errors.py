from __future__ import annotations

import pytest

from minifilter_forced_access.core.errors import LimitError, ParseError


def test_parse_error_message_and_where():
    plain = ParseError("bad value")
    assert plain.message == "bad value" and plain.where is None
    assert str(plain) == "bad value"
    located = ParseError("bad value", "create_sites[2].addr")
    assert located.where == "create_sites[2].addr"
    assert "create_sites[2].addr" in str(located) and str(located).startswith("bad value")


def test_limit_error_is_a_parse_error():
    error = LimitError("too many", "create_sites")
    assert isinstance(error, ParseError)
    with pytest.raises(ParseError):
        raise error
