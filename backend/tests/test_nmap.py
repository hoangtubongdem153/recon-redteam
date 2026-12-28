from app.scanner import parse_nmap


def test_nmap_import_keeps_only_open_service_details(tmp_path):
    report = tmp_path / "nmap.xml"
    report.write_text(
        '<?xml version="1.0"?><nmaprun><host><address addr="8.8.8.8" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="443"><state state="open"/>'
        '<service name="https" product="Example Server" version="1.2" method="probed"/></port>'
        '<port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>',
        encoding="utf-8",
    )
    assert list(parse_nmap(report)) == [{"ip": "8.8.8.8", "port": 443, "protocol": "tcp",
                                        "name": "https", "product": "Example Server",
                                        "version": "1.2", "method": "probed"}]

