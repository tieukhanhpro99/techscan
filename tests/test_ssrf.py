import pytest

from app.security import SSRFError, is_ip_blocked, validate_proxy_url, validate_url


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.5",
        "not-an-ip",
    ],
)
def test_blocked_ips(ip: str):
    assert is_ip_blocked(ip) is True


@pytest.mark.parametrize("ip", ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"])
def test_allowed_public_ips(ip: str):
    assert is_ip_blocked(ip) is False


@pytest.mark.asyncio
async def test_validate_url_blocks_schemes_creds_and_private_dns():
    for bad in [
        "file:///etc/passwd",
        "ftp://example.com",
        "https://user:pass@example.com/",
        "http://localhost:8000/",
        "http://metadata.google.internal/",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1/",
        "http://[::1]/",
    ]:
        with pytest.raises(SSRFError):
            await validate_url(bad)

    async def fake_private_resolver(_host: str, _port: int | None):
        return ["93.184.216.34", "10.0.0.5"]

    with pytest.raises(SSRFError):
        await validate_url("https://rebind.example.com/", resolver=fake_private_resolver)

    async def fake_public_resolver(_host: str, _port: int | None):
        return ["93.184.216.34"]

    url, ips = await validate_url("https://example.com/", resolver=fake_public_resolver)
    assert url == "https://example.com/"
    assert ips == ["93.184.216.34"]


def test_validate_proxy_url():
    assert validate_proxy_url(None) is None
    assert validate_proxy_url("") is None
    assert validate_proxy_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert validate_proxy_url("socks5://user:pass@proxy.example:1080") == "socks5://user:pass@proxy.example:1080"
    with pytest.raises(ValueError):
        validate_proxy_url("ftp://proxy.example:21")
