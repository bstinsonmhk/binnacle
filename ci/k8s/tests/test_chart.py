"""Tests for what the Helm chart renders. They need helm and PyYAML, and no cluster."""

import os
import re
import subprocess
import sys
import time
import unittest
from pathlib import Path

import yaml

K8S = Path(__file__).resolve().parent.parent
ROOT = K8S.parent.parent
CHART = ROOT / "charts" / "binnacle-dns"
sys.path.insert(0, str(K8S))

import probe  # noqa: E402


def helm(*settings, release="binnacle-dns", namespace="binnacle"):
    command = ["helm", "template", release, str(CHART), "--namespace", namespace]
    for setting in settings:
        command += ["--set", setting]
    return subprocess.run(command, capture_output=True, text=True)


def render(*settings, **options):
    """The objects by kind and name."""
    result = helm(*settings, **options)
    if result.returncode:
        raise AssertionError(result.stderr)
    objects = [part for part in yaml.safe_load_all(result.stdout) if part]
    return {(part["kind"], part["metadata"]["name"]): part for part in objects}


def pod_of(objects):
    [daemonset] = [part for (kind, _), part in objects.items() if kind == "DaemonSet"]
    return daemonset["spec"]["template"]["spec"]


class Chart(unittest.TestCase):
    def setUp(self):
        self.objects = render()
        self.daemonset = self.objects["DaemonSet", "binnacle-dns"]
        self.pod = pod_of(self.objects)
        [self.container] = self.pod["containers"]
        self.service = self.objects["Service", "binnacle-dns"]["spec"]

    def test_it_contains_these_objects_and_no_rights(self):
        self.assertEqual(
            sorted(self.objects),
            [
                ("ConfigMap", "binnacle-dns-seed"),
                ("DaemonSet", "binnacle-dns"),
                ("NetworkPolicy", "binnacle-dns"),
                ("Service", "binnacle-dns"),
                ("Service", "binnacle-dns-headless"),
                ("ServiceAccount", "binnacle-dns"),
            ],
        )
        # Milestone 6 adds a ConfigMap for runtime changes, which must never be here.
        self.assertIs(self.pod["automountServiceAccountToken"], False)

    def test_the_versions_are_those_of_the_program(self):
        cargo = (ROOT / "Cargo.toml").read_text()
        version = re.search(r'^version = "(.*)"$', cargo, re.MULTILINE).group(1)
        chart = yaml.safe_load((CHART / "Chart.yaml").read_text())
        self.assertEqual((chart["version"], chart["appVersion"]), (version, version))
        self.assertEqual(
            self.container["image"], f"ghcr.io/bstinsonmhk/binnacle-dns:{version}"
        )

    def test_one_service_has_port_53_for_both_protocols(self):
        self.assertEqual(self.service["type"], "LoadBalancer")
        self.assertEqual(self.service["externalTrafficPolicy"], "Local")
        ports = [(port["protocol"], port["port"]) for port in self.service["ports"]]
        self.assertEqual(ports, [("UDP", 53), ("TCP", 53)])
        offered = {
            (port["name"], port["protocol"]): port["containerPort"]
            for port in self.container["ports"]
        }
        for port in self.service["ports"]:
            # Another number would make an upgrade with Helm 3 lose TCP.
            self.assertEqual(offered[port["targetPort"], port["protocol"]], 1053)

    def test_the_address_becomes_the_annotation_of_metallb(self):
        service = render("service.address=192.168.1.53")["Service", "binnacle-dns"]
        self.assertEqual(
            service["metadata"]["annotations"],
            {"metallb.io/loadBalancerIPs": "192.168.1.53"},
        )

    def test_two_address_families_reach_the_service_and_the_listener(self):
        # No cluster test runs dual-stack; this checks the values reach the right places.
        # docs/install.md marks the live answer over both families as (not tried).
        objects = render(
            r"service.address=192.0.2.53\,2001:db8::53",
            "service.ipFamilyPolicy=RequireDualStack",
            "listenAddress=[::]",
            "service.ipFamilies={IPv4,IPv6}",
        )
        self.assertEqual(
            objects["Service", "binnacle-dns"]["metadata"]["annotations"][
                "metallb.io/loadBalancerIPs"
            ],
            "192.0.2.53,2001:db8::53",
        )
        service = objects["Service", "binnacle-dns"]["spec"]
        self.assertEqual(service["ipFamilyPolicy"], "RequireDualStack")
        self.assertEqual(service["ipFamilies"], ["IPv4", "IPv6"])
        env = {
            var["name"]: var.get("value")
            for var in pod_of(objects)["containers"][0]["env"]
        }
        # "[::]" binds both families inside the pod.
        self.assertEqual(env["BINNACLE_DNS_LISTEN"], "[::]:1053")
        self.assertEqual(env["BINNACLE_HTTP_LISTEN"], "[::]:8080")

    def test_values_for_ipv6_have_to_agree(self):
        both = r"service.address=192.0.2.53\,2001:db8::53"
        require = "service.ipFamilyPolicy=RequireDualStack"
        prefer = "service.ipFamilyPolicy=PreferDualStack"
        families = "service.ipFamilies={IPv4,IPv6}"
        listen = "listenAddress=[::]"
        for settings, named in (
            ((both, require), "listenAddress"),
            ((prefer,), "listenAddress"),
            (("service.address=2001:db8::53",), "listenAddress"),
            (("service.ipFamilies={IPv6}",), "listenAddress"),
            ((both, listen), "ipFamilyPolicy"),
            ((families, listen), "ipFamilyPolicy"),
            (("service.address=192.0.2.53", require, listen), "service.address"),
            ((r"service.address=192.0.2.53\,192.0.2.54", require, listen), "two IPv4"),
            (("service.address=2001:db8::53", "service.ipFamilies={IPv4}", listen), "IPv6"),
        ):
            with self.subTest(settings):
                result = helm(*settings)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(named, result.stderr)
        for settings in (
            (both, require, listen),
            (both, prefer, families, listen),
            (require, listen),
            # On a cluster with one family, this is a Service with one address.
            ("service.address=192.0.2.53", prefer, listen),
            ("service.address=2001:db8::53", "service.ipFamilies={IPv6}", listen),
            (listen,),
        ):
            with self.subTest(settings):
                render(*settings)

    def test_the_seed_is_mounted_as_a_whole(self):
        [mount] = [m for m in self.container["volumeMounts"] if m["name"] == "seed"]
        self.assertEqual(
            mount, {"name": "seed", "mountPath": "/etc/binnacle", "readOnly": True}
        )
        volume = {"name": "seed", "configMap": {"name": "binnacle-dns-seed"}}
        self.assertIn(volume, self.pod["volumes"])

    def test_a_changed_seed_does_not_restart_the_pods(self):
        changed = render("seed.content=version: 1 # changed")
        self.assertNotEqual(changed, self.objects)
        self.assertEqual(changed["DaemonSet", "binnacle-dns"], self.daemonset)

    def test_a_config_map_of_your_own_is_used_and_not_created(self):
        objects = render("seed.existingConfigMap=mine")
        self.assertNotIn("ConfigMap", [kind for kind, _ in objects])
        volume = {"name": "seed", "configMap": {"name": "mine"}}
        self.assertIn(volume, pod_of(objects)["volumes"])

    def test_the_server_has_no_privileges(self):
        self.assertEqual(
            self.container["securityContext"],
            {
                "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True,
                "capabilities": {"drop": ["ALL"]},
            },
        )
        self.assertIs(self.pod["securityContext"]["runAsNonRoot"], True)
        self.assertEqual(self.pod["securityContext"]["runAsUser"], 65532)
        self.assertIn("memory", self.container["resources"]["limits"])

    def test_only_a_directory_on_the_node_needs_the_step_as_root(self):
        [step] = self.pod["initContainers"]
        self.assertEqual(
            step["securityContext"]["capabilities"],
            {"drop": ["ALL"], "add": ["CHOWN", "FOWNER"]},
        )
        pod = pod_of(render("state.type=emptyDir"))
        self.assertNotIn("initContainers", pod)
        self.assertIn({"name": "state", "emptyDir": {}}, pod["volumes"])

    def test_two_releases_never_share_a_directory(self):
        def directory(**options):
            [volume] = [
                v for v in pod_of(render(**options))["volumes"] if v["name"] == "state"
            ]
            return volume["hostPath"]["path"]

        paths = {
            directory(),
            directory(release="second"),
            directory(namespace="other"),
        }
        self.assertEqual(len(paths), 3, paths)

    def test_an_upgrade_starts_the_new_pod_first(self):
        self.assertEqual(
            self.daemonset["spec"]["updateStrategy"]["rollingUpdate"],
            {"maxSurge": 1, "maxUnavailable": 0},
        )
        # The template says why.
        self.assertNotIn("minReadySeconds", self.daemonset["spec"])

    def test_there_is_time_to_stop(self):
        # Stopping takes up to 9.5 seconds (src/app.rs).
        delay = self.container["lifecycle"]["preStop"]["sleep"]["seconds"]
        self.assertGreater(self.pod["terminationGracePeriodSeconds"], delay + 9.5)

    def test_the_instance_is_named_after_the_node(self):
        [variable] = [
            v for v in self.container["env"] if v["name"] == "BINNACLE_INSTANCE_NAME"
        ]
        self.assertEqual(variable["valueFrom"]["fieldRef"]["fieldPath"], "spec.nodeName")

    def test_the_query_log_is_off_until_a_value_turns_it_on(self):
        self.assertEqual(self.container["args"], ["--state-dir=/state"])
        pod = pod_of(render("queryLog.enabled=true", "queryLog.days=7"))
        self.assertEqual(
            pod["containers"][0]["args"],
            ["--state-dir=/state", "--query-log", "--query-log-days=7"],
        )

    def test_the_name_is_in_one_value(self):
        text = helm("name=compass", "image.repository=x", release="r", namespace="dns").stdout
        self.assertIn("app.kubernetes.io/name: compass", text)
        # Left are the chart's own name, the path of the seed file and the variables.
        rest = re.sub(
            r"helm\.sh/chart: \S+|# Source: \S+|/etc/binnacle\b|BINNACLE_\w+|#.*", "", text
        )
        self.assertNotIn("binnacle", rest.lower())

    def test_prometheus_is_let_in_or_the_chart_refuses(self):
        refused = helm("serviceMonitor.enabled=true")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("networkPolicy.metricsFrom", refused.stderr)
        objects = render(
            "serviceMonitor.enabled=true",
            "networkPolicy.metricsFrom[0].namespaceSelector.matchLabels.a=b",
        )
        wanted = objects["ServiceMonitor", "binnacle-dns"]["spec"]["selector"]["matchLabels"]
        labels = {
            name: part["metadata"]["labels"]
            for (kind, name), part in objects.items()
            if kind == "Service"
        }
        found = [name for name, have in labels.items() if wanted.items() <= have.items()]
        self.assertEqual(found, ["binnacle-dns-headless"])
        rules = objects["NetworkPolicy", "binnacle-dns"]["spec"]["ingress"]
        self.assertEqual([len(rule["ports"]) for rule in rules], [2, 1])

    def test_directories_of_the_system_are_refused(self):
        # As root, the first step takes the directory away from everybody else.
        refused = """/ /etc /var /usr /home /etc/rancher /usr/bin /usr/local/binnacle /run/binnacle
            /root/binnacle /var/lib /var/log /var/run/binnacle /home/alex /var/lib/rancher
            /var/lib/rancher/k3s /var/lib/kubelet/pods /var/lib/. /srv/../etc /var/lib/"""
        for path in refused.split():
            with self.subTest(path):
                result = helm(f"state.hostPath={path}")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("hostPath", result.stderr)
        for path in (
            "/var/lib/binnacle-dns",
            "/var/lib/binnacle-dns/a/b",
            "/srv/binnacle",
            "/mnt/disk/binnacle",
            "/home/alex/binnacle",
            "/opt/.binnacle",
        ):
            with self.subTest(path):
                volumes = pod_of(render(f"state.hostPath={path}"))["volumes"]
                self.assertIn(path, [v.get("hostPath", {}).get("path") for v in volumes])

    def test_wrong_values_are_refused(self):
        for setting in (
            "service.adress=192.168.1.53",
            "service.address=nas.lan",
            "state.type=nfs",
            "state.hostPath=/",
            "queryLog.days=0",
        ):
            with self.subTest(setting):
                self.assertNotEqual(helm(setting).returncode, 0)


class Probe(unittest.TestCase):
    def test_only_the_wanted_address_in_reply_to_this_query_counts(self):
        query = probe.question("a.example", 7)
        reply = query[:6] + b"\0\1" + query[8:] + b"\0\0\0\0"
        self.assertTrue(probe.is_answer(reply, query, "0.0.0.0"))
        self.assertFalse(probe.is_answer(reply, query, "192.0.2.1"))
        self.assertFalse(probe.is_answer(b"\0\1" + reply[2:], query, "0.0.0.0"))
        self.assertFalse(probe.is_answer(query, query, "0.0.0.0"))

    def test_silence_is_reported(self):
        # Nothing listens on this address.
        watcher = subprocess.Popen(
            [sys.executable, str(K8S / "probe.py"), "127.0.0.253", "a.example", "0.0.0.0"],
            stdout=subprocess.PIPE,
            text=True,
            env=os.environ,
        )
        time.sleep(1.5)
        watcher.terminate()
        lines = watcher.communicate(timeout=10)[0].splitlines()
        self.assertEqual([line.split()[0] for line in lines], ["tcp", "udp"])
        for line in lines:
            fields = dict(field.split("=") for field in line.split()[1:])
            self.assertEqual(fields["asked"], fields["lost"])
            self.assertGreater(int(fields["longest_gap_ms"]), 500)


if __name__ == "__main__":
    unittest.main()
