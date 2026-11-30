import re
from types import SimpleNamespace

import pytest

from ptrclassify import PTRClassifier, classify, parse_ptr_record


def test_hyperscan_engine_matches_standard_engine(monkeypatch):
    class FakeDatabase:
        def compile(self, expressions, ids, flags):
            self.patterns = [
                (pattern.decode(), pattern_id)
                for pattern, pattern_id in zip(expressions, ids)
            ]

        def scan(self, subject, match_event_handler):
            text = subject.decode()
            for pattern, pattern_id in self.patterns:
                match = re.search(pattern, text, re.IGNORECASE)
                if match:
                    match_event_handler(pattern_id, match.start(), match.end(), 0, None)

    fake_hyperscan = SimpleNamespace(
        Database=FakeDatabase,
        HS_FLAG_CASELESS=1,
        HS_FLAG_SOM_LEFTMOST=2,
    )
    monkeypatch.setattr("ptrclassify.classifier.import_module", lambda _name: fake_hyperscan)

    hostname = (
        "120.166.151.3.in-addr.arpa. PTR "
        "ec2-3-151-166-120.us-east-2.compute.amazonaws.com."
    )
    hyperscan_result = PTRClassifier(engine="hyperscan").classify(hostname).to_dict()
    assert hyperscan_result == PTRClassifier().classify(hostname).to_dict()


def test_unknown_regexp_engine_is_rejected():
    with pytest.raises(ValueError, match="engine must be"):
        PTRClassifier(engine="unknown")


def values(value: str) -> set[str]:
    return {x.value for x in classify(value)}


def test_parse_full_ptr_line():
    record = parse_ptr_record(
        "101.228.147.188.in-addr.arpa. PTR 188.147.228.101.nat.umts.dynamic.t-mobile.pl."
    )
    assert record.address == "188.147.228.101"
    assert record.hostname == "188.147.228.101.nat.umts.dynamic.t-mobile.pl"


def test_dynamic_mobile_nat():
    got = values("188.147.228.101.nat.umts.dynamic.t-mobile.pl")
    assert {
        'ptrclassify:allocation="dynamic"',
        'ptrclassify:access="mobile"',
        'ptrclassify:translation="nat"',
    } <= got


def test_aws_ec2():
    c = PTRClassifier().classify(
        "120.166.151.3.in-addr.arpa. PTR ec2-3-151-166-120.us-east-2.compute.amazonaws.com."
    )
    got = set(c.values())
    assert {
        'ptrclassify:provider="amazon-aws"',
        'ptrclassify:hosting="cloud"',
        'ptrclassify:hosting="datacenter"',
        'ptrclassify:role="virtual-machine"',
        'ptrclassify:naming="ip-encoded"',
    } <= got
    assert c.hints["cloud_region"] == "us-east-2"


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        (
            "pool-74-96-220-47.washdc.fios.verizon.net",
            {"code": "washdc", "city": "Washington", "country": "US"},
        ),
        (
            "45-18-251-200.lightspeed.miamfl.sbcglobal.net",
            {"code": "miamfl", "city": "Miami", "region": "Florida"},
        ),
        (
            "server-3-162-174-12.ord56.r.cloudfront.net",
            {"code": "ord", "city": "Chicago", "country": "US"},
        ),
        (
            "n58-104-225-87.mrk2.qld.optusnet.com.au",
            {"code": "qld", "region": "Queensland", "country": "AU"},
        ),
    ],
)
def test_operator_scoped_location_extraction(hostname, expected):
    result = PTRClassifier().classify(hostname)
    assert result.locations
    serialized = result.to_dict()["locations"][0]
    assert expected.items() <= serialized.items()
    assert serialized["evidence"]
    assert serialized["rule_id"].startswith("location.")


def test_location_tokens_are_not_interpreted_outside_operator_template():
    result = PTRClassifier().classify("ord56.example.net")
    assert result.locations == []


@pytest.mark.parametrize(
    ("hostname", "tld", "country"),
    [
        ("188.147.228.101.nat.umts.dynamic.t-mobile.pl", "pl", "PL"),
        ("host.example.co.uk", "uk", "GB"),
        ("router.example.de.", "de", "DE"),
    ],
)
def test_country_code_tld_adds_country_location(hostname, tld, country):
    locations = PTRClassifier().classify(hostname).locations
    tld_location = next(
        location for location in locations if location.rule_id == "location.country-code-tld"
    )
    assert tld_location.code == tld
    assert tld_location.country == country
    assert tld_location.evidence == f".{tld}"
    assert tld_location.confidence < 0.8


@pytest.mark.parametrize("hostname", ["host.example.com", "ord56.example.net"])
def test_generic_tld_does_not_add_country_location(hostname):
    assert PTRClassifier().classify(hostname).locations == []


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        (
            "ec2-3-151-166-120.us-east-2.compute.amazonaws.com",
            {"code": "us-east-2", "region": "Ohio", "country": "US"},
        ),
        (
            "ec2-16-140-70-10.ap-southeast-4.compute.amazonaws.com",
            {"code": "ap-southeast-4", "city": "Melbourne", "country": "AU"},
        ),
        (
            "example-prod.westeurope.cloudapp.azure.com",
            {"code": "westeurope", "country": "NL"},
        ),
        (
            "example-prod.canadacentral.cloudapp.azure.com",
            {"code": "canadacentral", "city": "Toronto", "country": "CA"},
        ),
        (
            "server-1-2-3-4.yyz50.r.cloudfront.net",
            {"code": "yyz", "city": "Toronto", "country": "CA"},
        ),
    ],
)
def test_cloud_and_datacenter_location_extraction(hostname, expected):
    locations = PTRClassifier().classify(hostname).to_dict()["locations"]
    assert locations
    assert expected.items() <= locations[0].items()


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("example-prod.westeurope.cloudapp.azure.com", {"cloud", "datacenter", "virtual-machine"}),
        ("cache.example.fastly.net", {"cdn", "datacenter"}),
    ],
)
def test_additional_cloud_and_cdn_infrastructure_rules(hostname, expected):
    assert expected <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    ("record", "is_cdn"),
    [
        ("20.204.105.46.in-addr.arpa. PTR cluster020.hosting.cdn.ovh.net.", True),
        ("CLUSTER024.hosting.cdn.ovh.net.", True),
        ("cluster020.hosting.ovh.net", False),
        ("cluster020.hosting.cdn.ovh.net.example.org", False),
    ],
)
def test_ovh_hosting_and_cdn_classification(record, is_cdn):
    labels = values(record)
    assert 'ptrclassify:hosting="hosting"' in labels
    assert ('ptrclassify:hosting="cdn"' in labels) is is_cdn


def test_private_location_rules_are_extensible():
    classifier = PTRClassifier(extra_location_rules=[{
        "id": "location.example.site",
        "confidence": 0.97,
        "pattern": r"\.(?P<code>hq)\.example\.net$",
        "locations": {
            "hq": {"city": "Example City", "country": "ZZ"},
        },
    }])
    location = classifier.classify("router.hq.example.net").locations[0]
    assert location.city == "Example City"
    assert location.confidence == 0.97


def test_router_loopback():
    got = values("lo0-0.mrsnqe30.dk.ip.tdc.net")
    assert {'ptrclassify:role="router"', 'ptrclassify:role="loopback-interface"'} <= got


def test_bras():
    got = values("bras-base-toroon4443w-grc-100-184-146-120-165.dsl.bell.ca")
    assert {
        'ptrclassify:role="router"',
        'ptrclassify:role="broadband-aggregation"',
        'ptrclassify:access="dsl"',
    } <= got


def test_cname_is_not_ptr_classified():
    c = PTRClassifier().classify(
        "48.81.85.88.in-addr.arpa. CNAME 48.0-26.81.85.88.in-addr.arpa."
    )
    assert c.values() == ['ptrclassify:dns="cname"']


def test_all_sample_records_classify_without_error():
    from pathlib import Path
    classifier = PTRClassifier()
    sample = Path(__file__).parent / "data" / "sample.ptr"
    rows = [line for line in sample.read_text().splitlines() if line.strip()]
    assert len(rows) == 100
    for row in rows:
        classifier.classify(row)


def test_misp_taxonomy_covers_every_classifier_label():
    import json
    from pathlib import Path

    taxonomy_path = Path(__file__).parents[1] / "misp-taxonomy" / "machinetag.json"
    taxonomy = json.loads(taxonomy_path.read_text())
    declared = {
        (group["predicate"], entry["value"])
        for group in taxonomy["values"]
        for entry in group["entry"]
    }

    rules_path = (
        Path(__file__).parents[1] / "ptrclassify" / "data" / "rules.json"
    )
    rules = json.loads(rules_path.read_text())
    generated = {("naming", "ip-encoded"), ("naming", "generic-reverse"), ("dns", "cname")}
    assert {(rule["category"], rule["label"]) for rule in rules} | generated <= declared
    assert taxonomy["namespace"] == "ptrclassify"


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        (
            "217-62-56-51.cable.dynamic.v4.ziggo.nl",
            {
                'ptrclassify:allocation="dynamic"',
                'ptrclassify:access="cable"',
                'ptrclassify:access="residential"',
            },
        ),
        (
            "pool-74-96-220-47.washdc.fios.verizon.net",
            {
                'ptrclassify:allocation="dynamic"',
                'ptrclassify:access="fiber"',
                'ptrclassify:access="residential"',
            },
        ),
        (
            "45-18-251-200.lightspeed.miamfl.sbcglobal.net",
            {
                'ptrclassify:access="dsl"',
                'ptrclassify:access="residential"',
            },
        ),
        (
            "ool-18bdf614.dyn.optonline.net",
            {
                'ptrclassify:allocation="dynamic"',
                'ptrclassify:access="cable"',
                'ptrclassify:access="residential"',
            },
        ),
        (
            "dsl-208-230-135-189-dynamic.prod-infinitum.com.mx",
            {
                'ptrclassify:allocation="dynamic"',
                'ptrclassify:access="dsl"',
                'ptrclassify:access="residential"',
            },
        ),
        (
            "vps-56086a54.vps.ovh.net",
            {
                'ptrclassify:hosting="hosting"',
                'ptrclassify:hosting="datacenter"',
                'ptrclassify:role="virtual-machine"',
            },
        ),
        (
            "syn-150-220-194-060.biz.spectrum.com",
            {'ptrclassify:access="business"'},
        ),
        (
            "cpe-121-208-95-134.qb51.nqld.asp.telstra.net",
            {
                'ptrclassify:access="residential"',
                'ptrclassify:role="customer"',
            },
        ),
    ],
)
def test_sample_isp_templates(hostname, expected):
    assert expected <= values(hostname)


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("p3810018-ipxg12301sapodori.hokkaido.ocn.ne.jp", {"residential", "broadband"}),
        ("207.240.114.89.rev.vodafone.pt", {"residential", "broadband"}),
        ("pool-246-114-123-181.telecel.com.py", {"mobile", "customer"}),
        ("191.31.240.210.dynamic.adsl.gvt.net.br", {"residential", "dsl"}),
        ("217-209-174-218-no600.tbcn.telia.com", {"residential"}),
        ("host-82-58-205-5.retail.telecomitalia.it", {"residential", "dsl"}),
        ("host-2-102-205-112.as13285.net", {"residential"}),
        ("n58-104-225-87.mrk2.qld.optusnet.com.au", {"residential"}),
        ("S0106400fc14910b0.wk.shawcable.net", {"residential", "cable"}),
        ("a89-155-58-205.cpe.netcabo.pt", {"residential", "cable"}),
        ("50-78-234-6-static.hfc.comcastbusiness.net", {"business", "cable"}),
    ],
)
def test_additional_isp_domain_rules(hostname, expected):
    got = {label.label for label in classify(hostname)}
    assert expected <= got


@pytest.mark.parametrize(
    "hostname",
    [
        "vmi2847648.contaboserver.net",
        "66.55.149.8.choopa.net",
        "lvps87-230-81-0.dedicated.hosteurope.de",
    ],
)
def test_additional_hosting_domain_rules(hostname):
    assert {"hosting", "datacenter"} <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("ecs-60-202-166-148.compute.hwclouds-dns.com", {"cloud", "datacenter", "virtual-machine", "huawei-cloud"}),
        ("45.76.93.56.vultrusercontent.com", {"cloud", "datacenter", "virtual-machine", "vultr"}),
        ("static.154.119.217.95.clients.your-server.de", {"hosting", "datacenter", "hetzner"}),
        ("a104-99-31-223.deploy.static.akamaitechnologies.com", {"cdn", "datacenter", "akamai"}),
        ("KD113144064163.ppp-bb.dion.ne.jp", {"residential", "broadband", "dialup-ppp"}),
        ("c9501775.virtua.com.br", {"residential", "broadband", "cable"}),
        ("193-253-51-239.ftth.fr.orangecustomers.net", {"residential", "fiber"}),
        ("167-234-233-166.mobile.uscc.net", {"mobile", "customer"}),
        ("83-232-170-93.biz.kpn.net", {"business"}),
    ],
)
def test_new_operator_cloud_datacenter_and_cdn_rules(hostname, expected):
    assert expected <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("cm125-59-176-66.hkcable.com.hk", {"residential", "cable"}),
        ("14-133-116-213.area7c.commufa.jp", {"residential", "fiber"}),
        ("176-137-80-68.abo.bbox.fr", {"residential", "broadband"}),
        ("cpe-110-147-24-50.bpbn-r-032.cht.nsw.bigpond.net.au", {"residential", "broadband", "customer"}),
        ("host81-139-234-82.in-addr.btopenworld.com", {"residential", "broadband"}),
        ("d8D860B54.access.telenet.be", {"residential", "cable"}),
        ("220-235-88-7.dyn.iinet.net.au", {"residential", "broadband", "dynamic"}),
        ("85.103.149.119.dynamic.ttnet.com.tr", {"residential", "dsl", "dynamic"}),
        ("b5d53bb8.virtua.com.br", {"residential", "broadband", "cable"}),
        ("109.58.95.218.mobile.3.dk", {"mobile", "customer"}),
        ("77.119.13.156.wireless.dyn.drei.com", {"mobile", "customer", "dynamic"}),
        ("host-82-104-78-219.business.telecomitalia.it", {"business", "dsl"}),
        ("ec2-16-140-70-10.ap-southeast-4.compute.amazonaws.com", {"cloud", "datacenter", "virtual-machine", "amazon-aws"}),
        ("oc-129-148-242-116.compute.oraclecloud.com", {"cloud", "datacenter", "virtual-machine", "oracle-cloud"}),
        ("server-3-162-174-12.ord56.r.cloudfront.net", {"cdn", "datacenter", "amazon-cloudfront"}),
        ("a23-62-5-235.deploy.static.akamaitechnologies.com", {"cdn", "datacenter", "akamai"}),
        ("mta-225.fi2.lnmailer.net", {"hosting", "datacenter", "server"}),
    ],
)
def test_requested_operator_hosting_and_cdn_templates(hostname, expected):
    assert expected <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    ("hostname", "expected_location", "expected_rule"),
    [
        (
            "100ge0-36.core2.lax2.he.net",
            {"code": "lax", "city": "Los Angeles", "country": "US"},
            "location.hurricane-electric.pop",
        ),
        (
            "be3360.ccr42.lax01.atlas.cogentco.com",
            {"code": "lax", "city": "Los Angeles", "country": "US"},
            "location.cogent.pop",
        ),
        (
            "be2317.ccr32.sjc04.atlas.cogentco.com",
            {"code": "sjc", "city": "San Jose", "country": "US"},
            "location.cogent.pop",
        ),
    ],
)
def test_backbone_router_pop_location_and_use(hostname, expected_location, expected_rule):
    result = PTRClassifier().classify(hostname)
    assert 'ptrclassify:role="router"' in result.values()
    assert result.locations
    location = result.locations[0].to_dict()
    assert expected_location.items() <= location.items()
    assert location["rule_id"] == expected_rule


def test_backbone_pop_codes_are_operator_scoped():
    result = PTRClassifier().classify("core2.lax2.example.net")
    assert result.locations == []
    assert 'ptrclassify:role="router"' not in result.values()


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("mobile-107-239-8-137.mycingular.net", {"mobile", "residential", "customer"}),
        ("ntakta041220.akta.nt.ngn.ppp.infoweb.ne.jp", {"residential", "broadband", "dsl", "dialup-ppp"}),
        ("customer-GDL-105-254.megared.net.mx", {"residential", "cable", "customer"}),
        ("154-174.dsl.iskon.hr", {"residential", "dsl"}),
        ("83-245-148-191.elisa-laajakaista.fi", {"residential", "broadband"}),
        ("152-238-227-242.user.vtal.net.br", {"residential", "fiber", "customer"}),
        ("host-79-50-166-108.retail.telecomitalia.it", {"residential", "dsl"}),
        ("ool-44c0f074.dyn.optonline.net", {"residential", "cable", "dynamic"}),
        ("142.0.36.62.16clouds.com", {"hosting", "datacenter"}),
        ("85-10-137-222.colo.transip.net", {"hosting", "datacenter"}),
        ("nothing.attdns.com", {"reserved"}),
        ("145.172.EARLY-REGISTRATION.of.SURFnet.invalid", {"reserved"}),
    ],
)
def test_observed_operator_templates(hostname, expected):
    assert expected <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("114-35-107-6.hinet-ip.hinet.net", {"residential", "broadband"}),
        ("pw126035247087.25.panda-world.ne.jp", {"residential", "broadband"}),
        ("ti0092a430-1310.bb.online.no", {"residential", "broadband"}),
        ("user-164-126-14-86.play-internet.pl", {"residential", "broadband", "customer"}),
        ("193-45-28-28.customer.telia.com", {"residential", "broadband", "customer"}),
        ("177-103-38-216.dsl.telesp.net.br", {"residential", "dsl"}),
        ("103-80-121-215.customer.node1.com.au", {"residential", "broadband", "customer"}),
        ("ip-64-134-165-39.public.wayport.net", {"wireless", "customer"}),
        ("78-106-113-203.broadband.corbina.ru", {"residential", "broadband"}),
        ("h95-110-29-134.dyn.bashtel.ru", {"dynamic", "residential", "broadband"}),
        ("47.125.159.143.dyn.plus.net", {"dynamic", "residential", "broadband"}),
        ("178235217009.warszawa.vectranet.pl", {"residential", "broadband", "cable"}),
        ("83.0.74.217.internetdsl.tpnet.pl", {"residential", "dsl"}),
        ("253.21-180-91.adsl-dyn.isp.belgacom.be", {"dynamic", "residential", "dsl"}),
        ("061196219030.cidr.odn.ne.jp", {"residential", "broadband"}),
        ("2-54-222-229.orange.net.il", {"residential", "broadband"}),
        ("80-197-93-230-cable.dk.customer.tdc.net", {"residential", "cable", "customer"}),
        ("r167-59-180-237.dialup.adsl.anteldata.net.uy", {"residential", "dsl", "dialup-ppp"}),
        ("adsl-072-151-053-088.sip.bgk.bellsouth.net", {"residential", "dsl"}),
        ("h135-134-223-125.nwblwi.broadband.dynamic.tds.net", {"dynamic", "residential", "broadband"}),
        ("65.220.79.170.in-addr.arpa.verointernet.com.br", {"residential", "broadband"}),
        ("dsl-corp-42-43.transact.bm", {"business", "dsl"}),
        ("83-65-72-102.static.upcbusiness.at", {"static", "business", "cable"}),
        ("ev1s-69-57-129-59.theplanet.com", {"hosting", "datacenter"}),
        ("105.ip-213-32-70.eu", {"hosting", "datacenter"}),
        ("n-hp98.vps.webdock.cloud", {"hosting", "datacenter", "virtual-machine"}),
        ("ip-space.by.proserve.nl", {"hosting", "datacenter"}),
        ("undefined.hostname.localhost", {"reserved"}),
        ("no-reverse-dns.metronet-uk.com", {"reserved"}),
    ],
)
def test_isp_and_hosting_templates_from_august_2026_observations(hostname, expected):
    assert expected <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("188-206-112-135.mobile.kpn.net", {"mobile", "customer"}),
        ("248.109.69.86.rev.sfr.net", {"residential", "broadband"}),
        ("KD106170040172.au-net.ne.jp", {"residential", "broadband"}),
        ("h248.26.191.173.dynamic.ip.windstream.net", {"dynamic", "dsl"}),
        ("adsl-89-217-236-172.adslplus.ch", {"residential", "dsl"}),
        ("122-121-119-37.dynamic-ip.hinet.net", {"residential", "broadband"}),
        ("39.76.140.163.rev.iijmobile.jp", {"mobile", "customer"}),
        ("87-92-12-80.bb.dnainternet.fi", {"residential", "broadband"}),
        ("181-23-243-221.speedy.com.ar", {"residential", "broadband"}),
        ("ac019067.dynamic.ppp.asahi-net.or.jp", {"dynamic", "residential", "customer", "dialup-ppp"}),
        ("ipbcc32f2e.dynamic.kabel-deutschland.de", {"dynamic", "residential", "cable"}),
        ("net-93-71-178-238.cust.vodafonedsl.it", {"residential", "dsl", "customer"}),
        ("m90-141-140-116.cust.tele2.se", {"residential", "broadband", "customer"}),
        ("d24-150-23-131.home.cgocable.net", {"residential", "cable"}),
        ("50-116-38-102.ip.linodeusercontent.com", {"linode", "cloud", "datacenter", "virtual-machine"}),
        ("63-227-183-235.dia.static.qwest.net", {"static", "dedicated-internet", "business"}),
        ("121.242.7.41.static-pune.vsnl.net.in", {"static", "business"}),
        ("204.14.167.96.static.integritynet.com", {"static", "business"}),
        ("pc-49-13-160-190.cm.vtr.net", {"residential", "cable"}),
    ],
)
def test_2026_isp_and_cloud_templates(hostname, expected):
    assert expected <= {label.label for label in classify(hostname)}

@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("pc-202-55-213-254.cable.kumin.ne.jp", {"residential", "cable"}),
        ("ip67-93-5-117.z5-93-67.customer.algx.net", {"residential", "broadband", "customer"}),
        ("173-16-147-203.client.mchsi.com", {"residential", "cable"}),
        ("5-14-205-140.residential.rdsnet.ro", {"residential"}),
        ("bzq-84-108-164-220.cablep.bezeqint.net", {"residential", "cable"}),
        ("239-90-201-46.pool.ukrtel.net", {"dynamic", "residential", "broadband"}),
        ("123-110-252-88.best.dynamic.tbcnet.net.tw", {"dynamic", "residential", "broadband"}),
        ("109.85-87-107.dynamic.clientes.euskaltel.es", {"dynamic", "residential"}),
        ("178.104.11.37.dynamic.jazztel.es", {"dynamic", "residential", "dsl"}),
        ("198-57-141-197.unifiedlayer.com", {"hosting", "datacenter"}),
        ("f2.4c.3ca9.ip4.static.sl-reverse.com", {"static", "hosting", "datacenter"}),
        ("107-175-217-53-host.colocrossing.com", {"hosting", "datacenter"}),
        ("cj2hosting.nl", {"hosting", "datacenter"}),
    ],
)
def test_ptr_batch_operator_templates(hostname, expected):
    assert expected <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        (
            "dedi-kund-ips.vmheaven.io",
            {"customer", "hosting", "datacenter", "server"},
        ),
        ("dedi-kunde12.example.de", {"customer", "hosting", "datacenter", "server"}),
        ("dedicated-kunden7.example.de", {"customer", "hosting", "datacenter", "server"}),
    ],
)
def test_german_customer_dedicated_hosting_tokens(hostname, expected):
    assert expected <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    "hostname",
    [
        "undedi.example.de",
        "kundendienst.example.de",
    ],
)
def test_german_hosting_tokens_require_label_boundaries(hostname):
    labels = {label.label for label in classify(hostname)}
    assert "customer" not in labels
    assert "hosting" not in labels


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("l37-194-75-50.novotelecom.ru", {"residential", "broadband"}),
        ("c122251101068.v4.c-able.ne.jp", {"residential", "cable"}),
        ("mo49-96-125-153.iot.mopera.net", {"mobile", "customer"}),
        ("200-50-207-137.worldnetbrasil.com.br", {"residential", "broadband"}),
        ("156.166.201.128.cgnat.gpon.onetelecom.net.br", {"residential", "fiber", "cgnat"}),
        ("a88-202-160-197.openfiber.nl", {"residential", "fiber"}),
        ("176-73-59-81.ftth.glasoperator.nl", {"residential", "fiber"}),
        ("131-100-94-244.unifique.net", {"residential", "broadband"}),
        ("101.208-59-41.ttcl.co.tz", {"residential", "broadband"}),
    ],
)
def test_october_2026_isp_observations(hostname, expected):
    assert expected <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    "hostname",
    [
        "62-148-165-51-hosted-by.denit.net",
        "242.176.168.184.host.secureserver.net",
        "120.116.67.68.RevNetBunker1-120.revnet.host",
        "249.244-124-194.rdns.scalabledns.com",
    ],
)
def test_october_2026_hosting_provider_observations(hostname):
    assert {"hosting", "datacenter"} <= {label.label for label in classify(hostname)}


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        (
            "177.31.212.197.in-addr.arpa. PTR 177-31-212-197.r.airtel.co.zm.",
            {"mobile", "customer"},
        ),
        ("37-90-81-102.r.airtel.ug", {"mobile", "customer"}),
        ("127-107-115-137.r.airtel.mw", {"mobile", "customer"}),
        ("127-235-230-105.r.airtelkenya.com", {"mobile", "customer"}),
        ("46.67.166.40.tmi.telenormobil.no", {"mobile", "customer"}),
        ("mob-37-178-138-223.net.vodafone.it", {"mobile", "customer"}),
        ("179-240-149-147.3g.claro.net.br", {"mobile", "customer"}),
        ("42-78-183-228.emome-ip.hinet.net", {"mobile", "customer"}),
        ("122-63-174-96.mobile.spark.co.nz", {"mobile", "customer"}),
        ("15.128.77.218.hk.hi.dynamic.163data.com.cn", {"dynamic", "residential", "broadband"}),
        ("215.208.5.218.broad.zz.fj.dynamic.163data.com.cn", {"dynamic", "residential", "broadband"}),
        ("33B755CC.skybroadband.com.", {"broadband", "residential"}),
        ("abts-north-dynamic-080.110.161.122.airtelbroadband.in", {"dynamic", "broadband"}),
        ("p3b92bc79.narant01.ap.so-net.ne.jp", {"broadband", "residential"}),
        ("84.121.147.253.dyn.user.ono.com", {"dynamic", "broadband", "residential"}),
        ("wbur-dhcp199.bu.edu", {"dynamic", "education"}),
        (
            "218.171.218.94.in-addr.arpa. PTR dslb-094-218-171-218.094.218.pools.vodafone-ip.de.",
            {"dynamic", "dsl"},
        ),
        ("dyndsl-090-153-091-049-teleos.ewe-ip-backbone.de", {"dynamic", "dsl"}),
        ("89.red-95-120-170.dynamicip.rima-tde.net", {"dynamic"}),
        ("39.red-88-2-163.staticip.rima-tde.net", {"static"}),
        ("adsl196-81-7-206-196.adsl196-1.iam.net.ma", {"dsl"}),
        ("ip186-115-214-87.adsl2.static.versatel.nl", {"static", "dsl"}),
        ("vodsl-646.vo.lu.", {"dsl"}),
        ("modemcable128.232-70-69.static.videotron.ca", {"static", "cable"}),
        ("cm-134-228-219-157.buckeyecom.net", {"cable"}),
        ("catv61-89-208-4.sensyu.ne.jp", {"cable"}),
        ("opt-202-84-80-134.client.pikara.ne.jp", {"fiber"}),
        ("localhost", {"reserved"}),
        ("surfnet-cidr-block-98-145.invalid", {"reserved"}),
        ("fa-18.beth.k12.pa.us", {"education"}),
        ("brand-nk-0186.koleje.cuni.cz", {"education"}),
        ("35-239.nocv6.udg.mx", {"education"}),
        ("webmail.nsi.nl", {"server"}),
        ("cloudserver079963.home.pl", {"hosting", "datacenter", "server"}),
        ("185.108.206.61.static.quadranet.com", {"static", "hosting", "datacenter"}),
        ("vps8466-lb02.youcloud.hk", {"hosting", "datacenter", "virtual-machine"}),
    ],
)
def test_ptr_batch_classification(record, expected):
    assert expected <= {label.label for label in classify(record)}


def test_infinitum_dyn_uses_existing_operator_rules():
    labels = classify("dsl-187-134-59-237-dyn.prod-infinitum.com.mx")
    rule_ids = {rule_id for label in labels for rule_id in label.rule_ids}
    assert {"isp.infinitum.dsl", "isp.infinitum.res", "isp.infinitum.dynamic"} <= rule_ids


def test_route53_nameserver_provider_and_role():
    assert values("234.179.82.52.in-addr.arpa. PTR ns-1002.awsdns-cn-62.com.") == {
        'ptrclassify:provider="amazon-aws"',
        'ptrclassify:role="server"',
    }


@pytest.mark.parametrize(
    ("hostname", "unexpected"),
    [
        ("vodsl-646.example.lu", {"dsl"}),
        ("vodsl-office.vo.lu", {"dsl"}),
        ("vodsl-646.vo.lu.example.net", {"dsl"}),
        ("dns1.skybroadband.com", {"broadband", "residential"}),
        ("router.tmi.telenormobil.no", {"mobile", "customer"}),
        ("mob-37-178-138-223.net.vodafone.it.example.org", {"mobile", "customer"}),
        ("177-31-212-197.r.airtel.net", {"mobile", "customer"}),
        ("ns-1002.awsdns-cn-62.com.example.net", {"amazon-aws", "server"}),
        ("staticip.example.net", {"static"}),
        ("vps8466office.example.net", {"hosting", "virtual-machine"}),
    ],
)
def test_ptr_batch_patterns_keep_their_hostname_boundaries(hostname, unexpected):
    assert unexpected.isdisjoint(label.label for label in classify(hostname))


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        (
            "243.152.70.181.in-addr.arpa. PTR Dinamic-Tigo-181-70-152-243.tigo.com.co.",
            {"dynamic"},
        ),
        ("dinamic-tigo186-97-89-76.tigo.com.co", {"dynamic"}),
        ("bband-dyn253.95-103-190.t-com.sk", {"broadband", "dynamic"}),
        ("static605.adntelecom.pe", {"static"}),
        ("c-50-191-189-215.unallocated.comcastbusiness.net", {"reserved", "business"}),
        ("162.29.62.179.unassigned.ridsa.com.ar", {"reserved"}),
        ("34.106.broad.ha.dynamic.163data.com.cn", {"broadband", "residential", "dynamic"}),
        ("d157-106-48.home4.cgocable.net", {"cable", "residential"}),
        ("cm-182-17-245-250.revip14.asianet.co.th", {"cable"}),
        ("zaq7d041dc8.rev.zaq.ne.jp", {"cable"}),
        ("h195202190193.med.cm.kabsi.at", {"cable"}),
        ("196-213-2-79.static.isadsl.co.za", {"dsl", "static"}),
        ("adsl217.28.3.134.manx.net", {"dsl"}),
        ("xdsl-213-196-250-21.nc.de", {"dsl"}),
        ("38-186-118-231.tx.fiberfirstdns.com", {"fiber"}),
        ("118-232-211-18.dynamic.kbronet.com.tw", {"broadband", "dynamic"}),
        ("cpe-186-23-247-3.telecentro-reversos.com.ar", {"broadband", "customer"}),
        ("24-117-35-249.cpe.sparklight.net", {"broadband", "customer"}),
        ("m121-202-72-99.smartone.com", {"mobile", "customer"}),
        ("apn-37-248-64-11.dynamic.gprs.plus.pl", {"dynamic", "mobile", "customer"}),
        ("corporativo.gvt.net.br", {"business"}),
        ("static-97-66-195-194.earthlinkbusiness.net", {"static", "business"}),
        ("d57d3d74.static.ziggozakelijk.nl", {"static", "business"}),
        ("m-8d3a1f30.on.site.uni-stuttgart.de", {"education"}),
        ("mails1.cityoframsey.com", {"server"}),
        ("client-192-255-227-169.hostwindsdns.com", {"hosting", "datacenter"}),
        ("v564808.hosted-by-vdsina.com", {"hosting", "datacenter"}),
        ("vwp6342.webpack.hosteurope.de", {"hosting", "datacenter"}),
        ("shared-aoh37.rev.nazwa.pl", {"hosting", "datacenter"}),
    ],
)
def test_subscriber_allocation_and_hosting_ptr_templates(record, expected):
    assert expected <= {label.label for label in classify(record)}


@pytest.mark.parametrize(
    ("hostname", "expected_medium"),
    [
        ("dslb-188-104-177-111.188.104.pools.vodafone-ip.de", {"dsl"}),
        ("ip-149-172-249-010.um42.pools.vodafone-ip.de", {"cable"}),
        ("ip-149-172-249-010.other.pools.vodafone-ip.de", set()),
    ],
)
def test_vodafone_pool_labels_follow_the_access_template(hostname, expected_medium):
    tags = {label.label for label in classify(hostname)}
    assert {"residential", "broadband"} <= tags
    assert tags & {"dsl", "cable"} == expected_medium


def test_aws_global_accelerator_uses_static_anycast_labels():
    expected = {
        'ptrclassify:allocation="static"',
        'ptrclassify:network="anycast"',
        'ptrclassify:provider="amazon-aws"',
    }
    labels = classify("a485844e4ffdfa8fa.awsglobalaccelerator.com")
    assert {label.value for label in labels if label.category != "naming"} == expected
    assert expected.isdisjoint(values("a485844e4ffdfa8fa.awsglobalaccelerator.com.example.net"))


def test_iijmio_mail_gateway_is_a_server():
    assert values("mo-sg1511.iijmio.jp") == {'ptrclassify:role="server"'}
