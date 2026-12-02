from revengine.adapters.strings import _valid_ip


def test_version_numbers_are_not_ips():
    assert not _valid_ip("4.0.1.0")
    assert not _valid_ip("1.0.0.0")


def test_real_ips_are_kept():
    assert _valid_ip("192.168.1.5")
    assert _valid_ip("127.0.0.1")