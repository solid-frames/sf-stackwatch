#!/usr/bin/env python3
"""Tests fuer sf-cve-check.py ohne Netz: die Quellen werden durch Beispielantworten ersetzt.

Aufruf: python3 -I test_sf_cve_check.py   (aus dem Repo-Verzeichnis)
Die Beispielantworten folgen dem Format der echten APIs (Stand 2026-11-02).
"""

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sfc", os.path.join(HERE, "sf-cve-check.py"))
sfc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sfc)

NGINX_PAGE = """<html><body><ul>
<li><p>Buffer overflow when using alias with rewrite<br>Severity: medium<br>
<a href="https://my.f5.com/manage/s/article/K000162416">Advisory</a><br>
<a href="https://www.cve.org/CVERecord?id=CVE-2026-15176">CVE-2026-15176</a><br>
Not vulnerable: 1.31.7+, 1.30.6+<br>Vulnerable: 0.1.29-1.31.6</p></li>
<li><p>Request body injection in HTTP/3<br>Severity: medium<br>
<a href="https://my.f5.com/manage/s/article/K000162613">Advisory</a><br>
<a href="https://www.cve.org/CVERecord?id=CVE-2026-95101">CVE-2026-95101</a><br>
Not vulnerable: 1.31.7+, 1.30.6+<br>Vulnerable: 1.25.0-1.31.6</p></li>
<li><p>Buffer overread in the ngx_http_mp4_module<br>Severity: medium<br>
<a href="https://my.f5.com/x">Advisory</a><br><a href="x">CVE-2024-7347</a><br>
Not vulnerable: 1.27.1+, 1.26.2+<br>Vulnerable: 1.5.13-1.27.0</p></li>
</ul></body></html>"""

EOL = {
    "php": [{"name": "8.5", "isEol": False, "eolFrom": "2029-12-31",
             "latest": {"name": "8.5.12", "link": "https://www.php.net/ChangeLog-8.php#8.5.12"}},
            {"name": "8.4", "isEol": False, "eolFrom": "2028-12-31", "latest": {"name": "8.4.27"}},
            {"name": "7.4", "isEol": True, "eolFrom": "2022-11-28", "latest": {"name": "7.4.33"}}],
    "mysql": [{"name": "8.0", "isEol": True, "eolFrom": "2026-04-30", "latest": {"name": "8.0.46"}},
              {"name": "8.4", "isEol": False, "eolFrom": "2032-04-30", "latest": {"name": "8.4.13"}}],
    "nginx": [{"name": "1.30", "isEol": False, "latest": {"name": "1.30.6"}}],
    "redis": [{"name": "7.4", "isEol": False, "latest": {"name": "7.4.6"}}],
    "ubuntu": [{"name": "24.04", "isEol": False, "eolFrom": "2029-05-31", "latest": {"name": "24.04.5"}}],
    "docker-engine": [{"name": "28", "isEol": False, "latest": {"name": "28.5.1"}}],
}

WPV_PLUGIN = {
    "complianz-gdpr": [
        {"uuid": "a" * 64, "name": "Complianz < 7.5.6 - Stored XSS",
         "operator": {"min_version": None, "min_operator": None, "max_version": "7.5.6",
                      "max_operator": "lt", "unfixed": "0", "closed": "0"},
         "source": [{"id": "CVE-2026-11111", "name": "x", "link": "https://www.cve.org/CVERecord?id=CVE-2026-11111"}],
         "impact": {"cvss": {"score": "7.2", "severity": "h"}}},
        {"uuid": "b" * 64, "name": "Complianz < 6.0.0 - alt",
         "operator": {"min_version": None, "min_operator": None, "max_version": "6.0.0",
                      "max_operator": "lt", "unfixed": "0", "closed": "0"},
         "source": [{"id": "CVE-2022-0001", "name": "x", "link": "x"}],
         "impact": {"cvss": {"score": "6.1", "severity": "m"}}},
    ],
    "burst-statistics": [
        {"uuid": "c" * 64, "name": "Burst <= 3.7.2 - SQLi, kein Fix",
         "operator": {"min_version": "3.0.0", "min_operator": "ge", "max_version": "3.7.2",
                      "max_operator": "le", "unfixed": "1", "closed": "0"},
         "source": [{"id": "CVE-2026-22222", "name": "x", "link": "x"}],
         "impact": {"cvss3": {"score": "9.8", "severity": "critical"}}},
    ],
}

GH_ADV = {
    "louislam/uptime-kuma": [
        {"ghsa_id": "GHSA-abcd-efgh-ijkl", "cve_id": "CVE-2026-33333", "severity": "high",
         "summary": "SSRF in monitor", "html_url": "https://github.com/x",
         "cvss": {"score": 7.5},
         "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "uptime-kuma"},
                              "vulnerable_version_range": ">= 2.0.0-beta.0, < 2.0.3",
                              "patched_versions": "2.0.3"}]},
    ],
    "crowdsecurity/crowdsec": [],
    "VictoriaMetrics/VictoriaLogs": [],
    "invoiceninja/invoiceninja": [
        {"ghsa_id": "GHSA-wxyz-1234-abcd", "cve_id": "CVE-2026-44001", "severity": "high",
         "summary": "SSRF beim PDF-Rendering", "html_url": "https://github.com/x",
         "cvss": {"score": 8.1},
         "vulnerabilities": [{"package": {"ecosystem": "composer", "name": "invoiceninja/invoiceninja"},
                              "vulnerable_version_range": "< 5.13.27",
                              "patched_versions": "5.13.27"}]},
    ],
}
GH_REL = {"louislam/uptime-kuma": "2.0.3", "crowdsecurity/crowdsec": "v1.7.3",
          "VictoriaMetrics/VictoriaLogs": "v1.53.0",
          "invoiceninja/invoiceninja": "v5.14.1"}

OSV_DETAIL = {
    "openssl": [
        {"id": "UBUNTU-CVE-2026-44444", "upstream": ["CVE-2026-44444"],
         "severity": [{"type": "Ubuntu", "score": "high"}],
         "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl"},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
                                                                   {"fixed": "3.0.13-0ubuntu3.6"}]}]}]},
        {"id": "UBUNTU-CVE-2026-55555", "upstream": ["CVE-2026-55555"],
         "severity": [{"type": "Ubuntu", "score": "low"}],
         "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl"},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]},
    ],
    "linux": [
        {"id": "UBUNTU-CVE-2021-44228", "upstream": ["CVE-2021-44228"],
         "severity": [{"type": "Ubuntu", "score": "medium"}],
         "affected": [{"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "linux"},
                       "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]},
    ],
}


def fake_open(self, url, data=None, headers=None, timeout=30):
    def j(obj):
        return json.dumps(obj).encode()
    if url.startswith(sfc.OSV_BATCH):
        return j({"results": [{"vulns": [{"id": "x"}]} if q["package"]["name"] in OSV_DETAIL else {}
                              for q in data["queries"]]})
    if url.startswith(sfc.OSV_QUERY):
        return j({"vulns": OSV_DETAIL.get(data["package"]["name"], [])})
    if url == sfc.NGINX_ADVISORIES:
        return NGINX_PAGE.encode()
    if "endoflife.date" in url:
        prod = url.rstrip("/").rsplit("/", 1)[-1]
        if prod not in EOL:
            raise urllib.error.HTTPError(url, 404, "nf", {}, None)
        return j({"result": {"name": prod, "releases": EOL[prod]}})
    if "wpvulnerability.net/plugin/" in url or "wpvulnerability.net/theme/" in url:
        slug = url.rstrip("/").rsplit("/", 1)[-1]
        return j({"error": 0, "message": None,
                  "data": {"name": slug, "vulnerability": WPV_PLUGIN.get(slug, [])}})
    if "wpvulnerability.net/core/" in url:
        return j({"error": 0, "message": None, "data": {"core": "6.9.1", "vulnerability": []}})
    if "wpvulnerability.net/" in url:      # php, mysql, redis
        return j({"error": 0, "message": None, "data": {"vulnerability": []}})
    if url == sfc.WP_VERSION_CHECK:
        return j({"offers": [{"response": "latest", "current": "6.9.1"}]})
    if "api.github.com/repos/" in url:
        repo = "/".join(url.split("/repos/")[1].split("/")[:2])
        if "/releases/latest" in url:
            return j({"tag_name": GH_REL[repo], "html_url": "https://github.com/%s/releases" % repo})
        return j(GH_ADV.get(repo, []))
    if url == sfc.CLOUDPANEL_CHANGELOG:
        return (b"<h2>v2.5.5 - [2026-10-20]</h2><h3>Security</h3><ul><li>Fixed x</li></ul>"
                b"<h2>v2.5.4 - [2026-07-01]</h2><ul><li>y</li></ul>")
    if url == sfc.CISA_KEV:
        return j({"vulnerabilities": [{"cveID": "CVE-2021-44228"}, {"cveID": "CVE-2026-33333"}]})
    if url.startswith("https://api.first.org/"):
        cves = url.split("cve=")[1].split(",")
        return j({"data": [{"cve": c, "epss": "0.0123"} for c in cves]})
    raise urllib.error.URLError("unerwartete URL im Test: " + url)


INVENTORY = {
    "host": "panel", "collected_at": "2026-11-02T05:00:00+00:00",
    "os": {"id": "ubuntu", "version": "24.04", "codename": "noble"},
    "kernel": {"running": "6.8.0-80-generic", "reboot_required": True, "reboot_pkgs": ["linux-base"]},
    "packages": [
        {"name": "libssl3t64", "version": "3.0.13-0ubuntu3.4", "source": "openssl",
         "source_version": "3.0.13-0ubuntu3.4", "origin": "Ubuntu"},
        {"name": "openssl", "version": "3.0.13-0ubuntu3.4", "source": "openssl",
         "source_version": "3.0.13-0ubuntu3.4", "origin": "Ubuntu"},
        {"name": "linux-image-6.8.0-80-generic", "version": "6.8.0-80.80", "source": "linux",
         "source_version": "6.8.0-80.80", "origin": "Ubuntu"},
        {"name": "curl", "version": "8.5.0-2ubuntu10.6", "source": "curl",
         "source_version": "8.5.0-2ubuntu10.6", "origin": "Ubuntu"},
        {"name": "nginx", "version": "1.30.3-2+clp-noble", "source": "nginx",
         "source_version": "1.30.3-2+clp-noble", "origin": "CloudPanel"},
        {"name": "cloudpanel", "version": "2.5.4", "source": "cloudpanel",
         "source_version": "2.5.4", "origin": "CloudPanel"},
    ],
    "apt_pending": [
        {"name": "nginx", "from": "1.30.3-2+clp-noble", "to": "1.30.6-1+clp-noble",
         "repos": "CloudPanel:noble/main", "security": False},
        {"name": "curl", "from": "8.5.0-2ubuntu10.6", "to": "8.5.0-2ubuntu10.7",
         "repos": "Ubuntu:24.04/noble-security", "security": True},
    ],
    "apt_lists_age_h": 3.0,
    "services": [
        {"id": "nginx", "version": "1.30.3", "package": "nginx", "package_version": "1.30.3-2+clp-noble",
         "origin": "CloudPanel"},
        {"id": "mysql", "version": "8.0.43", "package": "percona-server-server", "origin": "Percona",
         "label": "Percona Server"},
        {"id": "redis", "version": "7.4.6", "package": "redis-server", "origin": "Ubuntu"},
        {"id": "crowdsec", "version": "1.7.2", "package": "crowdsec", "origin": "crowdsec"},
        {"id": "php", "version": "8.5.10", "branch": "8.5", "pools": 11, "package": "php8.5-fpm",
         "origin": "CloudPanel"},
        {"id": "php", "version": "7.4.33", "branch": "7.4", "pools": 0, "package": "php7.4-fpm",
         "origin": "CloudPanel"},
        {"id": "cloudpanel", "version": "2.5.4", "package": "cloudpanel", "origin": "CloudPanel"},
    ],
    "containers": [
        {"name": "uptime-kuma", "image": "louislam/uptime-kuma", "tag": "2.0.2", "version": "2.0.2"},
        {"name": "victorialogs", "image": "victoriametrics/victoria-logs", "tag": "v1.53.0",
         "version": "1.53.0"},
        {"name": "debian-app-1", "image": "invoiceninja/invoiceninja-debian", "tag": "5.13.20",
         "version": "5.13.20"},
        {"name": "watchtower", "image": "containrrr/watchtower", "tag": "latest", "version": None},
    ],
    "wordpress": [
        {"site": "aerist.de", "core": "6.9.1", "plugins": [
            {"name": "complianz-gdpr", "status": "active", "version": "7.5.5", "update": "available",
             "update_version": "7.5.6"},
            {"name": "sf_core_security", "status": "must-use", "version": "1.0.11"}],
         "themes": [{"name": "bricks", "status": "active", "version": "2.1"}]},
        {"site": "blueprint.gvmnet.de", "core": "6.9.1", "plugins": [
            {"name": "complianz-gdpr", "status": "inactive", "version": "7.5.4", "update": "none"},
            {"name": "burst-statistics", "status": "inactive", "version": "3.7.2", "update": "none"}],
         "themes": []},
    ],
    "warnings": [],
}


SAFE_UID = os.getuid() or __import__("pwd").getpwnam("nobody").pw_uid


class Base(unittest.TestCase):
    def setUp(self):
        self._orig = sfc.Sources._open
        sfc.Sources._open = fake_open
        sfc.time.sleep = lambda s: None
        self.tmp = tempfile.mkdtemp()
        os.environ.update({"STATE_DIR": self.tmp, "IGNORE_FILE": os.path.join(self.tmp, "ignore"),
                           "KUMA_PUSH_URL": "", "WORDFENCE_API_KEY": ""})
        sfc.QUIET = True

    def tearDown(self):
        sfc.Sources._open = self._orig

    def evaluate(self, inv=None):
        cfg = sfc.Config()
        src = sfc.Sources(cfg)
        fnd, notes, self.problems = sfc.evaluate(cfg, json.loads(json.dumps(inv or INVENTORY)), src)
        return cfg, src, fnd, notes


class Versions(unittest.TestCase):
    def test_vcmp(self):
        self.assertLess(sfc.vcmp("1.30.3", "1.30.10"), 0)
        self.assertLess(sfc.vcmp("2.0.0-beta.2", "2.0.0"), 0)
        self.assertLess(sfc.vcmp("2.0.0-beta.2", "2.0.0-rc1"), 0)
        self.assertEqual(sfc.vcmp("v1.7.3", "1.7.3"), 0)
        self.assertEqual(sfc.vcmp("6.9", "6.9.0"), 0)

    def test_pick_fixes(self):
        # Fix aus dem eigenen Zweig zuerst, nicht der erste der Liste
        self.assertEqual(sfc.pick_fixes("1.8.2", ["1.7.8", "1.8.3"])[0], "1.8.3")
        self.assertEqual(sfc.pick_fixes("1.7.2", ["1.7.8", "1.8.3"])[0], "1.7.8")
        # kein Fix im eigenen Zweig: naechsthoehere Version
        self.assertEqual(sfc.pick_fixes("1.9.0", ["1.7.8", "2.0.1"])[0], "2.0.1")
        # eine Angabe oder keine Version: unveraendert
        self.assertEqual(sfc.pick_fixes("1.8.2", ["1.8.3"]), ["1.8.3"])
        self.assertEqual(sfc.pick_fixes(None, ["1.7.8", "1.8.3"]), ["1.7.8", "1.8.3"])

    def test_dpkg(self):
        self.assertLess(sfc.dpkg_cmp("3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.6"), 0)
        self.assertLess(sfc.dpkg_cmp("1.0~rc1-1", "1.0-1"), 0)
        self.assertGreater(sfc.dpkg_cmp("1:1.0-1", "2.0-1"), 0)
        self.assertLess(sfc.dpkg_cmp("8.5.0-2ubuntu10.6", "8.5.0-2ubuntu10.10"), 0)
        self.assertEqual(sfc.dpkg_cmp("1.30.3-2+clp-noble", "1.30.3-2+clp-noble"), 0)

    def test_osv_range(self):
        ev = [{"introduced": "0"}, {"fixed": "3.0.13-0ubuntu3.6"}]
        self.assertEqual(sfc.osv_range_hit("3.0.13-0ubuntu3.4", ev), (True, "3.0.13-0ubuntu3.6"))
        self.assertEqual(sfc.osv_range_hit("3.0.13-0ubuntu3.16", ev), (False, None))
        self.assertEqual(sfc.osv_range_hit("1.0-1", [{"introduced": "0"}]), (True, None))
        two = [{"introduced": "0"}, {"fixed": "1.0-2"}, {"introduced": "1.0-5"}, {"fixed": "1.0-7"}]
        self.assertEqual(sfc.osv_range_hit("1.0-3", two), (False, None))
        self.assertEqual(sfc.osv_range_hit("1.0-6", two), (True, "1.0-7"))
        self.assertEqual(sfc.osv_range_hit("1.0-3", [{"introduced": "0"}, {"last_affected": "1.0-3"}]),
                         (True, None))

    def test_ghsa_range(self):
        self.assertTrue(sfc.in_ghsa_range("2.0.2", ">= 2.0.0-beta.0, < 2.0.3"))
        self.assertFalse(sfc.in_ghsa_range("2.0.3", ">= 2.0.0-beta.0, < 2.0.3"))
        self.assertFalse(sfc.in_ghsa_range("1.23.0", ">= 2.0.0-beta.0, < 2.0.3"))
        self.assertTrue(sfc.in_ghsa_range("1.6.0", "<= 1.6.0"))
        self.assertFalse(sfc.in_ghsa_range("1.6.0", ""))

    def test_nginx(self):
        entries = sfc.parse_nginx_advisories(NGINX_PAGE)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["ids"], ["CVE-2026-15176"])
        self.assertEqual(entries[0]["not_vulnerable"], ["1.31.7", "1.30.6"])
        self.assertEqual(sfc.nginx_affected("1.30.3", entries[0]), (True, "1.30.6"))
        self.assertEqual(sfc.nginx_affected("1.30.6", entries[0]), (False, None))
        self.assertEqual(sfc.nginx_affected("1.31.7", entries[0]), (False, None))
        self.assertEqual(sfc.nginx_affected("1.32.0", entries[0]), (False, None))
        self.assertEqual(sfc.nginx_affected("1.29.0", entries[0]), (True, "1.31.7"))
        self.assertEqual(sfc.nginx_affected("1.30.3", entries[2]), (False, None))


class Evaluate(Base):
    def test_findings(self):
        cfg, src, fnd, notes = self.evaluate()
        keys = set(fnd.items)
        self.assertEqual(src.errors, {})
        # Ubuntu: Fix verfuegbar, ein Befund fuer das Quellpaket (beide Binaerpakete)
        f = fnd.items["ubuntu:openssl:3.0.13-0ubuntu3.6"]
        self.assertEqual(f["severity"], "high")
        self.assertIn("CVE-2026-44444", f["ids"])
        self.assertIn("libssl3t64", f["title"])
        # Ubuntu: ohne Fix, mit KEV-Treffer
        u = fnd.items["ubuntu-unfixed:linux"]
        self.assertTrue(u["kev"])
        self.assertTrue(sfc.relevant(cfg, u))
        self.assertFalse(sfc.relevant(cfg, fnd.items["ubuntu-unfixed:openssl"]))
        self.assertEqual(fnd.items["ubuntu-unfixed:openssl"]["ids"], ["CVE-2026-55555"])

        # apt: Sicherheitsupdate ohne OSV-Treffer, Fremd-Repo-Update als Release
        self.assertIn("apt-security:curl:8.5.0-2ubuntu10.7", keys)
        self.assertEqual(fnd.items["apt-release:nginx:1.30.6-1+clp-noble"]["kind"], "release")
        # nginx: zwei Advisories treffen 1.30.3, das alte mp4 nicht
        self.assertEqual(fnd.items["nginx:CVE-2026-15176"]["fixed"], "1.30.6")
        self.assertIn("nginx:CVE-2026-95101", keys)
        self.assertNotIn("nginx:CVE-2024-7347", keys)
        # EOL: MySQL 8.0 mit Percona-Hinweis, PHP 7.4 als ungenutzt markiert
        m = fnd.items["eol:mysql:8.0"]
        self.assertIn("Percona", m["title"])
        self.assertIn("Oracle", m["note"])
        self.assertIn("keine Site", fnd.items["eol:php:7.4"]["title"])
        self.assertIn("release:php:8.5.12", keys)
        # Redis kommt aus Ubuntu: keine Upstream-Pruefung
        self.assertFalse(any(k.startswith(("release:redis", "eol:redis")) for k in keys))
        # Ubuntu selbst: kein Punktrelease-Rauschen
        self.assertFalse(any(k.startswith("release:ubuntu") for k in keys))
        # CloudPanel: neueres Release mit Security-Abschnitt
        self.assertEqual(fnd.items["cloudpanel:security:2.5.5"]["severity"], "high")
        # GitHub: Kuma-Advisory trifft 2.0.2, KEV im Test gesetzt
        k = fnd.items["uptime-kuma:CVE-2026-33333"]
        self.assertEqual(k["fixed"], "2.0.3")
        self.assertTrue(k["kev"])
        self.assertIn("release:crowdsec:1.7.3", keys)
        # Invoice Ninja: Advisory trifft 5.13.20 (Fix 5.13.27), neueres Release 5.14.1
        i = fnd.items["invoiceninja:CVE-2026-44001"]
        self.assertEqual(i["fixed"], "5.13.27")
        self.assertIn("release:invoiceninja:5.14.1", keys)
        self.assertFalse(any(k.startswith("release:victorialogs") for k in keys))
        self.assertTrue(any("watchtower" in n for n in notes))
        # WordPress: gleiche Luecke auf zwei Sites = ein Befund mit beiden Versionen
        c = fnd.items["wp-plugin:complianz-gdpr:CVE-2026-11111"]
        self.assertEqual(c["severity"], "high")
        self.assertEqual(c["fixed"], "7.5.6")
        self.assertEqual(sorted(c["where"]), ["aerist.de (7.5.5)", "blueprint.gvmnet.de (7.5.4, inaktiv)"])
        self.assertEqual(c["component"], "plugin complianz-gdpr")
        self.assertEqual(c["installed"], "7.5.5")   # erster Fund bleibt stehen
        self.assertNotIn("wp-plugin:complianz-gdpr:CVE-2022-0001", keys)
        b = fnd.items["wp-plugin:burst-statistics:CVE-2026-22222"]
        self.assertIsNone(b["fixed"])
        self.assertEqual(b["note"], "noch kein Fix")
        self.assertFalse(any("sf_core_security" in k for k in keys))
        # EPSS wird angehaengt
        self.assertAlmostEqual(c["epss"], 0.0123)

    def test_ubuntu_fix_already_installed(self):
        inv = json.loads(json.dumps(INVENTORY))
        for p in inv["packages"]:
            if p["source"] == "openssl":
                p["source_version"] = p["version"] = "3.0.13-0ubuntu3.16"
        cfg, src, fnd, notes = self.evaluate(inv)
        self.assertFalse(any(k.startswith("ubuntu:openssl:") for k in fnd.items))
        self.assertEqual(fnd.items["ubuntu-unfixed:openssl"]["ids"], ["CVE-2026-55555"])

    def test_ignore(self):
        cfg, src, fnd, notes = self.evaluate()
        ignores, problems = sfc.load_ignores("/nonexistent", "2026-11-02")
        self.assertEqual(ignores, [])
        path = os.path.join(self.tmp, "ig")
        with open(path, "w") as fh:
            fh.write("# Kommentar\n"
                     "nginx:CVE-2026-95101 2027-01-31 HTTP/3 nicht aktiv\n"
                     "CVE-2026-15176 2026-10-01 abgelaufen\n"
                     "CVE-2026-11111 ohne Datum\n")
        ignores, problems = sfc.load_ignores(path, "2026-11-02")
        self.assertEqual([i["id"] for i in ignores], ["nginx:CVE-2026-95101"])
        self.assertEqual(len(problems), 2)
        self.assertTrue(sfc.ignored(fnd.items["nginx:CVE-2026-95101"], ignores))
        self.assertFalse(sfc.ignored(fnd.items["nginx:CVE-2026-15176"], ignores))
        self.assertFalse(sfc.ignored(fnd.items["wp-plugin:complianz-gdpr:CVE-2026-11111"], ignores))

    def test_source_errors_do_not_abort(self):
        def broken(self, url, data=None, headers=None, timeout=30):
            if "wpvulnerability" in url:
                raise urllib.error.URLError("down")
            return fake_open(self, url, data, headers, timeout)
        sfc.Sources._open = broken
        cfg, src, fnd, notes = self.evaluate()
        self.assertIn("wpvulnerability", src.errors)
        self.assertIn("nginx:CVE-2026-15176", fnd.items)


class MainRun(Base):
    def _main(self, *args, collected_at=None, write=True, push_ok=True):
        inv = os.path.join(self.tmp, "inv.json")
        if write:
            data = dict(INVENTORY, collected_at=collected_at or sfc.now_utc().isoformat(timespec="seconds"))
            with open(inv, "w") as fh:
                json.dump(data, fh)
        sys.argv = ["sf-cve-check.py", "--inventory", inv] + list(args)
        pushes = []
        orig_push = sfc.push
        sfc.push = lambda url, status, msg, dry: pushes.append((status, msg)) or push_ok
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                rc = sfc.main()
        finally:
            sfc.push = orig_push
        return rc, out.getvalue(), pushes

    def test_dry_run_writes_nothing(self):
        rc, out, pushes = self._main("--dry-run")
        self.assertEqual(rc, 1)
        self.assertIn("== Sicherheitsluecken mit Fix (handeln)", out)
        self.assertIn("Neustart noetig", out)
        self.assertEqual(pushes[0][0], "down")
        self.assertEqual(os.listdir(self.tmp), ["inv.json"])
        out.encode("ascii")   # Bericht nur ASCII

    def test_alert_once_then_up(self):
        rc, out, pushes = self._main()
        self.assertEqual(pushes[-1][0], "down")
        self.assertIn("KEV", pushes[-1][1])
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "report-latest.txt")))
        state = json.load(open(os.path.join(self.tmp, "state.json")))["findings"]
        # Ubuntu-Paket mit Auto-Update: erst nach der Schonfrist melden
        self.assertFalse(state["ubuntu:openssl:3.0.13-0ubuntu3.6"].get("alerted"))
        self.assertTrue(state["nginx:CVE-2026-15176"].get("alerted") is None)  # medium: nicht relevant
        self.assertTrue(state["eol:mysql:8.0"]["alerted"])
        rc, out, pushes = self._main()
        self.assertEqual(pushes[-1][0], "up")
        # Schonfrist abgelaufen: openssl meldet jetzt
        state = json.load(open(os.path.join(self.tmp, "state.json")))
        state["findings"]["ubuntu:openssl:3.0.13-0ubuntu3.6"]["first_seen"] = "2026-10-01T00:00:00+00:00"
        json.dump(state, open(os.path.join(self.tmp, "state.json"), "w"))
        rc, out, pushes = self._main()
        self.assertEqual(pushes[-1][0], "down")
        self.assertIn("openssl", pushes[-1][1])

    def test_up_before_down_when_monitor_is_already_down(self):
        rc, out, pushes = self._main()
        self.assertEqual([p[0] for p in pushes], ["down"])       # vorher UP: kein Zwischen-UP noetig
        path = os.path.join(self.tmp, "state.json")
        state = json.load(open(path))
        self.assertEqual(state["last_status"], "down")
        # ein weiterer Befund wird neu: Monitor ist schon DOWN, also erst UP, dann DOWN
        state["findings"]["eol:mysql:8.0"]["alerted"] = False
        json.dump(state, open(path, "w"))
        rc, out, pushes = self._main()
        self.assertEqual([p[0] for p in pushes], ["up", "down"])
        # kein neuer Befund: nur UP
        rc, out, pushes = self._main()
        self.assertEqual([p[0] for p in pushes], ["up"])
        self.assertEqual(json.load(open(path))["last_status"], "up")

    def test_failed_push_keeps_findings_unalerted(self):
        os.environ["KUMA_PUSH_URL"] = "http://kuma.invalid/api/push/x"
        try:
            rc, out, pushes = self._main(push_ok=False)
            self.assertEqual(rc, 2)
            state = json.load(open(os.path.join(self.tmp, "state.json")))["findings"]
            self.assertFalse(state["eol:mysql:8.0"].get("alerted"))
            # Kuma ist wieder erreichbar: dieselben Befunde melden jetzt
            rc, out, pushes = self._main()
            self.assertEqual(pushes[-1][0], "down")
            self.assertIn("neu", pushes[-1][1])
            state = json.load(open(os.path.join(self.tmp, "state.json")))["findings"]
            self.assertTrue(state["eol:mysql:8.0"]["alerted"])
        finally:
            os.environ.pop("KUMA_PUSH_URL", None)

    def test_stale_inventory(self):
        rc, out, pushes = self._main(collected_at="2026-01-01T00:00:00+00:00")
        self.assertEqual(rc, 2)
        self.assertEqual(pushes[-1][0], "down")
        self.assertIn("sf-cve-inventory", pushes[-1][1])
        self.assertIn("h alt", out)                     # steht auch im Bericht
        # danach frisches Inventar: wieder normal
        rc, out, pushes = self._main()
        self.assertEqual(rc, 1)

    def test_missing_inventory(self):
        rc, out, pushes = self._main(write=False)
        self.assertEqual(rc, 2)
        self.assertEqual(pushes[-1][0], "down")
        self.assertIn("Inventar nicht lesbar", pushes[-1][1])


class InventoryFile(unittest.TestCase):
    def test_write_inventory(self):
        import grp as _grp
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "inventory.json")
        group = _grp.getgrgid(os.getgid()).gr_name
        sfc.write_inventory({"host": "x", "packages": []}, path, group)
        st = os.stat(path)
        self.assertEqual(st.st_mode & 0o777, 0o640)
        self.assertEqual(st.st_gid, os.getgid())
        self.assertEqual(json.load(open(path))["host"], "x")
        self.assertEqual(os.listdir(tmp), ["inventory.json"])   # keine Reste
        with self.assertRaises(KeyError):
            sfc.write_inventory({}, path, "gruppe-gibt-es-nicht")
        self.assertEqual(os.listdir(tmp), ["inventory.json"])

    def test_age(self):
        now = sfc.now_utc()
        self.assertLess(sfc.inventory_age_hours({"collected_at": now.isoformat()}, now), 0.01)
        self.assertIsNone(sfc.inventory_age_hours({}, now))
        self.assertGreater(sfc.inventory_age_hours({"collected_at": "2026-01-01T00:00:00"}, now), 1000)

    def test_wp_list_fallback(self):
        calls = []
        orig = sfc._wp_json

        def fake(root, user, args):
            calls.append(args)
            return None if "--skip-update-check" in args else [{"name": "x", "version": "1.0", "status": "active"}]
        sfc._wp_json = fake
        try:
            self.assertEqual(sfc._wp_list("/r", "u", "plugin", "--fields=name"),
                             ([{"name": "x", "version": "1.0", "status": "active"}], 0))
        finally:
            sfc._wp_json = orig
        self.assertEqual(len(calls), 2)


class AuditRun1(Base):
    """Befunde aus dem Audit vom 03.11.2026 (Commit 672ccc6), als Tests nachgestellt."""

    def hostile_inventory(self):
        inv = json.loads(json.dumps(INVENTORY))
        inv["wordpress"][0]["themes"] = [1]                       # Site A: kompromittiert
        inv["wordpress"][0]["plugins"].append({"name": "x/../../core", "version": "1", "status": "active"})
        return inv

    def test_medium_hostile_site_does_not_hide_other_sites(self):
        cfg, src, fnd, notes = self.evaluate(self.hostile_inventory())
        # Site B (blueprint) mit verwundbarem Plugin wird trotzdem gefunden
        self.assertIn("wp-plugin:burst-statistics:CVE-2026-22222", fnd.items)
        # und Site A ebenfalls, soweit ihre Eintraege gueltig sind
        self.assertIn("aerist.de (7.5.5)", fnd.items["wp-plugin:complianz-gdpr:CVE-2026-11111"]["where"])
        self.assertTrue(any("aerist.de" in p and "unerwarteter Form" in p for p in self.problems))
        self.assertFalse(any("x/../../core" in k for k in fnd.items))

    def test_medium_incomplete_check_pushes_down(self):
        inv_path = os.path.join(self.tmp, "inv.json")
        data = dict(self.hostile_inventory(), collected_at=sfc.now_utc().isoformat(timespec="seconds"))
        with open(inv_path, "w") as fh:
            json.dump(data, fh)
        sys.argv = ["sf-cve-check.py", "--inventory", inv_path, "--dry-run"]
        pushes = []
        orig = sfc.push
        sfc.push = lambda url, status, msg, dry: pushes.append((status, msg)) or True
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                rc = sfc.main()
        finally:
            sfc.push = orig
        self.assertEqual(rc, 2)
        self.assertEqual(pushes[-1][0], "down")
        self.assertIn("unvollstaendig", pushes[-1][1])
        self.assertIn("== Unvollstaendig geprueft", out.getvalue())

    def test_medium_broken_site_entries(self):
        inv = json.loads(json.dumps(INVENTORY))
        inv["wordpress"].insert(0, [1])                           # kein Objekt
        inv["wordpress"].insert(0, {"site": "a/b", "core": "6.9"})  # boeser Name
        cfg, src, fnd, notes = self.evaluate(inv)
        self.assertIn("wp-plugin:burst-statistics:CVE-2026-22222", fnd.items)
        self.assertEqual(sum("uebersprungen" in p for p in self.problems), 2)
        inv["wordpress"] = {"kaputt": 1}
        cfg, src, fnd, notes = self.evaluate(inv)
        self.assertTrue(any("unerwartete Form" in p for p in self.problems))

    def test_inventory_errors_become_problems(self):
        inv = dict(INVENTORY, errors=["WordPress x: wp-cli fehlgeschlagen (rc 1), Site nicht geprueft"])
        cfg, src, fnd, notes = self.evaluate(inv)
        self.assertIn("WordPress x: wp-cli fehlgeschlagen (rc 1), Site nicht geprueft", self.problems)

    def test_low_hostile_wp_output_does_not_crash_inventory(self):
        outputs = {"core": (0, "PHP Warning: irgendwas\n6.9.1\n"),
                   "plugin": (0, json.dumps([1, {"name": "ok-plugin", "version": "1.0", "status": "active"}])),
                   "theme": (0, json.dumps({"kein": "array"}))}
        orig = sfc._wp
        sfc._wp = lambda root, user, args: outputs[args[0]]
        try:
            errors = []
            site = sfc._wp_site("/home/a/htdocs/a.de", "a", "--fields=x", errors)
        finally:
            sfc._wp = orig
        self.assertEqual(site["core"], "6.9.1")
        self.assertEqual([p["name"] for p in site["plugins"]], ["ok-plugin"])
        self.assertEqual(site["themes"], [])
        # ein verworfener Plugin-Eintrag und eine Theme-Ausgabe, die keine Liste ist (= Fehlschlag)
        self.assertEqual(len(errors), 2)
        self.assertTrue(any("Theme-Liste fehlgeschlagen" in e for e in errors))
        # Kern-Version mit fremdem Text in der letzten Zeile: Site wird nicht erfasst, aber gemeldet
        sfc._wp = lambda root, user, args: (0, "6.9.1 <script>")
        try:
            errors = []
            self.assertIsNone(sfc._wp_site("/home/a/htdocs/a.de", "a", "--fields=x", errors))
        finally:
            sfc._wp = orig
        self.assertIn("Site nicht geprueft", errors[0])

    def test_low_one_site_exception_keeps_others(self):
        tmp = tempfile.mkdtemp()
        for name in ("a.de", "b.de"):
            os.makedirs(os.path.join(tmp, name))
            open(os.path.join(tmp, name, "wp-config.php"), "w").close()
        os.environ["WP_GLOB"] = os.path.join(tmp, "*", "wp-config.php")
        orig = sfc._wp_site

        def boom(root, user, fields, errors):
            if root.endswith("a.de"):
                raise AttributeError("x")
            return {"site": "b.de", "core": "6.9.1", "plugins": [], "themes": []}
        sfc._wp_site = boom
        orig_uid = sfc.docroot_owner_uid
        sfc.docroot_owner_uid = lambda root: SAFE_UID
        try:
            errors = []
            sites = sfc.inv_wordpress(sfc.Config(), [], errors)
        finally:
            sfc._wp_site = orig
            sfc.docroot_owner_uid = orig_uid
            os.environ.pop("WP_GLOB")
        self.assertEqual([s["site"] for s in sites], ["b.de"])
        self.assertTrue(any("a.de" in e and "abgebrochen" in e for e in errors))

    def test_wp_list_failure_is_an_error_not_an_empty_list(self):
        for rc in (1, 124, 125):
            orig = sfc._wp
            sfc._wp = lambda root, user, args, rc=rc: (0, "6.5.2\n") if args[0] == "core" else (rc, "")
            try:
                errors = []
                site = sfc._wp_site("/home/a/htdocs/a.de", "a", "--fields=x", errors)
            finally:
                sfc._wp = orig
            self.assertEqual(site["plugins"], [])
            self.assertTrue(any("Plugin-Liste fehlgeschlagen" in e for e in errors), rc)
            self.assertTrue(any("Theme-Liste fehlgeschlagen" in e for e in errors), rc)
        # eine leere, aber gueltige Liste ist kein Fehler
        sfc._wp = lambda root, user, args: (0, "6.5.2\n") if args[0] == "core" else (0, "[]")
        try:
            errors = []
            sfc._wp_site("/home/a/htdocs/a.de", "a", "--fields=x", errors)
        finally:
            sfc._wp = orig
        self.assertEqual(errors, [])

    def test_docroot_symlink_and_root_owner_are_refused(self):
        tmp = tempfile.mkdtemp()
        real = os.path.join(tmp, "real")
        os.makedirs(real)
        open(os.path.join(real, "wp-config.php"), "w").close()
        os.symlink(real, os.path.join(tmp, "link"))
        self.assertIsNone(sfc.docroot_owner_uid(os.path.join(tmp, "link")))
        self.assertIsNotNone(sfc.docroot_owner_uid(real))
        os.environ["WP_GLOB"] = os.path.join(tmp, "*", "wp-config.php")
        called = []
        orig_site, orig_uid = sfc._wp_site, sfc.docroot_owner_uid
        sfc._wp_site = lambda root, user, fields, errors: called.append(user)
        try:
            for fake, text in ((None, "Symlink"), (0, "gehoert root")):
                sfc.docroot_owner_uid = lambda root, fake=fake: fake
                errors, called[:] = [], []
                sfc.inv_wordpress(sfc.Config(), [], errors)
                self.assertEqual(called, [], text)
                self.assertTrue(any(text in e for e in errors), text)
        finally:
            sfc._wp_site, sfc.docroot_owner_uid = orig_site, orig_uid
            os.environ.pop("WP_GLOB")

    def test_apt_failure_is_an_inventory_error(self):
        orig = sfc.run
        try:
            for rc in (124, 100, 127):
                sfc.run = lambda cmd, timeout=120, user=None, max_bytes=None, rc=rc: (rc, "")
                with self.assertRaises(sfc.PartFailed) as cm:
                    sfc.inv_apt_pending()
                self.assertIn("rc %d" % rc, str(cm.exception))
        finally:
            sfc.run = orig

    def test_source_200_with_error_or_new_shape_is_reported(self):
        cfg = sfc.Config()
        src = sfc.Sources(cfg)
        fnd = sfc.Findings()
        src.get = lambda *a, **k: {"error": 1, "data": None, "message": "x"}
        sfc.wpv_check("plugin", "x", "1.0", src, fnd, "plugin x", "a.de", True, "wp-plugin")
        self.assertIn("wpvulnerability", src.errors)
        self.assertNotIn("wpvulnerability", src.dead)          # sperrt nicht die ganze Quelle
        # bekannter Normalfall: unbekanntes Plugin = error 0 und leere Daten, kein Fehler
        src = sfc.Sources(cfg)
        src.get = lambda *a, **k: {"error": 0, "data": {"vulnerability": None}}
        sfc.wpv_check("plugin", "x", "1.0", src, fnd, "plugin x", "a.de", True, "wp-plugin")
        self.assertEqual(src.errors, {})
        # endoflife.date: Antwort ohne erwartete Struktur
        src = sfc.Sources(cfg)
        src.get = lambda *a, **k: {"schema_version": "1.2.0", "umbenannt": []}
        sfc.check_endoflife("php", "8.1.0", ["php"], src, fnd, "panel")
        self.assertIn("endoflife.date", src.errors)

    def test_ubuntu_pro_packages_are_checked_in_the_pro_ecosystem(self):
        asked = {}

        class Src:
            errors = {}

            def get(self, source, url, data=None, **kw):
                for q in (data or {}).get("queries", []):
                    asked.setdefault(q["package"]["ecosystem"], []).append(q["package"]["name"])
                return {"results": [{} for _ in (data or {}).get("queries", [])]}
        inv = {"os": {"id": "ubuntu", "version": "24.04"}, "host": "x", "packages": [
            {"name": "curl", "source": "curl", "version": "1", "source_version": "1", "origin": "Ubuntu"},
            {"name": "jq", "source": "jq", "version": "2", "source_version": "2", "origin": "UbuntuESMApps"},
            {"name": "nginx", "source": "nginx", "version": "3", "source_version": "3",
             "origin": "packages-v1.cloudpanel.io"}]}
        sfc.check_ubuntu(inv, Src(), sfc.Findings())
        self.assertEqual(asked, {"Ubuntu:24.04:LTS": ["curl"], "Ubuntu:Pro:24.04:LTS": ["jq"]})
        self.assertTrue(sfc.ubuntu_origin("UbuntuESM") and sfc.ubuntu_origin("UbuntuESMApps"))
        self.assertFalse(sfc.ubuntu_origin("CloudPanel") or sfc.ubuntu_origin(None))

    def test_crash_in_main_pushes_down_and_exits_2(self):
        pushes = []
        orig_main, orig_push = sfc._main, sfc.push
        sfc._main = lambda: 1 / 0
        sfc.push = lambda url, status, msg, dry: pushes.append((status, msg)) or True
        sys.argv = ["sf-cve-check.py"]
        try:
            rc = sfc.main()
        finally:
            sfc._main, sfc.push = orig_main, orig_push
        self.assertEqual(rc, 2)
        self.assertEqual(pushes[-1][0], "down")
        self.assertIn("abgestuerzt (ZeroDivisionError)", pushes[-1][1])

    def test_wp_time_budget(self):
        tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(tmp, "a.de"))
        open(os.path.join(tmp, "a.de", "wp-config.php"), "w").close()
        os.environ.update({"WP_GLOB": os.path.join(tmp, "*", "wp-config.php"), "WP_TOTAL_TIMEOUT": "-1"})
        try:
            errors = []
            self.assertEqual(sfc.inv_wordpress(sfc.Config(), [], errors), [])
        finally:
            os.environ.pop("WP_GLOB")
            os.environ.pop("WP_TOTAL_TIMEOUT")
        self.assertTrue(any("Zeitbudget" in e for e in errors))

    def test_collect_part_failure(self):
        # Pakete fest vorgeben: der Test soll auch ohne dpkg laufen (Fedora, CI-Runner ohne Debian)
        fake_pkg = [{"name": "x", "version": "1", "source": "x", "source_version": "1", "origin": "Ubuntu"}]
        orig = sfc.inv_containers, sfc.inv_packages
        sfc.inv_containers = lambda: 1 / 0
        sfc.inv_packages = lambda warnings: fake_pkg
        try:
            inv = sfc.collect_inventory(sfc.Config(), with_wp=False)
        finally:
            sfc.inv_containers, sfc.inv_packages = orig
        self.assertEqual(inv["containers"], [])
        self.assertEqual(inv["packages"], fake_pkg)       # andere Teile laufen weiter
        self.assertIn("Inventar Container abgebrochen (ZeroDivisionError)", inv["errors"])


class AuditObservations(unittest.TestCase):
    def test_output_limit(self):
        rc, out = sfc.run([sys.executable, "-c", "print('x' * 100000)"], max_bytes=1000)
        self.assertEqual((rc, out), (125, ""))
        rc, out = sfc.run([sys.executable, "-c", "print('ok')"])
        self.assertEqual((rc, out.strip()), (0, "ok"))
        self.assertEqual(sfc.run(["gibt-es-nicht-xyz"])[0], 127)
        self.assertEqual(sfc.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=1)[0], 124)

    def test_slug_cannot_change_path(self):
        self.assertEqual(sfc.wpv_url("plugin", "a/../../core/6.0"),
                         "https://www.wpvulnerability.net/plugin/a%2F..%2F..%2Fcore%2F6.0/")
        self.assertEqual(sfc.wpv_url("plugin", "x?y#z"), "https://www.wpvulnerability.net/plugin/x%3Fy%23z/")
        rows, bad = sfc.clean_wp_rows([{"name": "a/b", "version": "1"}, {"name": "ok", "version": "1 2"},
                                       {"name": "ok", "version": "1.0", "status": "evil"},
                                       {"name": "gut", "version": "1.0", "status": "active", "update": "x"}])
        self.assertEqual((len(rows), bad), (1, 3))
        self.assertNotIn("update", rows[0])

    def test_wp_must_use_without_version(self):
        rows, bad = sfc.clean_wp_rows([
            {"name": "sf-autoupdate", "version": "", "status": "must-use"},
            {"name": "object-cache", "version": "", "status": "dropin"},
            {"name": "leer", "version": "", "status": "active"},
            {"name": "ohne", "version": "", "status": None}])
        self.assertEqual((sorted(r["name"] for r in rows), bad), (["object-cache", "sf-autoupdate"], 2))

    def test_old_kernel_packages(self):
        run = "6.8.0-147-generic"
        for name in ("linux-image-6.8.0-139-generic", "linux-headers-6.8.0-139", "linux-modules-6.8.0-139-generic",
                     "linux-tools-6.8.0-139"):
            self.assertTrue(sfc.old_kernel_abi(name, run), name)
        for name in ("linux-image-6.8.0-147-generic", "linux-headers-6.8.0-147", "linux-generic", "linux-libc-dev",
                     "openssl"):
            self.assertFalse(sfc.old_kernel_abi(name, run), name)
        self.assertFalse(sfc.old_kernel_abi("linux-image-6.8.0-139-generic", ""))

    def test_redirect_drops_token_on_foreign_host(self):
        h = sfc._NoAuthOnForeignRedirect()
        req = urllib.request.Request("https://api.github.com/repos/a/b", headers={"Authorization": "Bearer geheim"})
        new = h.redirect_request(req, None, 302, "Found", {}, "https://evil.example/x")
        self.assertFalse(new.has_header("Authorization"))
        new = h.redirect_request(req, None, 302, "Found", {}, "https://api.github.com/repositories/1")
        self.assertEqual(new.get_header("Authorization"), "Bearer geheim")


if __name__ == "__main__":
    unittest.main(verbosity=2)
