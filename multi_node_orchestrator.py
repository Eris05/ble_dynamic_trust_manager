"""
Multi-Node BLE Orchestrator - v6.7
Modificato per soddisfare le richieste del professore:
  - Flag --no-mitigation: scenario senza protezione (baseline di confronto)
  - Scenario HETERO: nodi malevoli con pattern casuale e variabile

CHANGELOG v6.7 (rispetto a v6.6):
- NUOVO: flag --no-mitigation -> TrustManager calcola ma non blocca mai
- NUOVO: scenario HETERO -> ogni nodo malevolo usa HeteroAttack
- NUOVO: import HeteroAttack con stesso pattern try/except degli altri attacchi
- INVARIATO: tutto il resto del codice e' identico a v6.6
"""

import asyncio
import argparse
import json
import os
import random
import time
import psutil
import threading
import sys
from datetime import datetime
from collections import defaultdict

from bumble.device import Device, Connection
from bumble.link import LocalLink
from bumble.controller import Controller
from bumble.host import Host
from bumble.core import UUID
from bumble.hci import Address
from bumble.gatt import Service, Characteristic, CharacteristicValue
from bumble.pairing import PairingConfig, PairingDelegate

from common import (
    setup_logging, create_keystore, load_keystore,
    KEYSTORE_DIR, AUDIT_DIR, TRUST_DIR, ensure_output_dirs,
)
from trust_logic import TrustManager, SecurityBucket, TrustState

try:
    from attacks.mitm_attack import MitmAttack
    from attacks.dos_attack import DosAttack
    from attacks.brute_attack import BruteAttack
    from attacks.downgrade_attack import DowngradeAttack
    from attacks.hetero_attack import HeteroAttack          # NUOVO v6.7
except ModuleNotFoundError:
    from attacks.attacks.mitm_attack import MitmAttack
    from attacks.attacks.dos_attack import DosAttack
    from attacks.attacks.brute_attack import BruteAttack
    from attacks.attacks.downgrade_attack import DowngradeAttack
    from attacks.attacks.hetero_attack import HeteroAttack  # NUOVO v6.7


DEPLOYMENT_PRESETS = {
    "SMALL": 15,
    "MEDIUM": 33,
    "LARGE": 106,
}

# NUOVO v6.7: aggiunto HETERO
SCENARIO_CHOICES = [
    "BASELINE",
    "LOW_GRAVITY",
    "MED_GRAVITY",
    "HIGH_GRAVITY",
    "MOSTLY_LOW",
    "MOSTLY_HIGH",
    "HOMOGENEOUS",
    "RANDOM",
    "COMBO",
    "HETERO",       # NUOVO v6.7: pattern eterogeneo per nodo
]

ATTACK_CHOICES = ["ALL", "MITM", "DOS", "BRUTE", "DOWNGRADE", "HETERO"]


# ============= CONFIGURAZIONE =============
class NodeConfig:
    def __init__(self, num_servers, num_malicious_servers, num_clients,
                 duration=120, verbose=True, audit_interval=10,
                 attack="ALL", scenario="COMBO", noise=0.0,
                 deployment="CUSTOM", attacker_ratio=None,
                 no_mitigation=False):             # NUOVO v6.7
        self.num_servers = num_servers
        self.num_malicious_servers = num_malicious_servers
        self.num_clients = num_clients
        self.duration = duration
        self.verbose = verbose
        self.audit_interval = audit_interval
        self.attack = attack.upper()
        self.scenario = scenario.upper()
        self.noise = noise
        self.deployment = deployment.upper()
        self.attacker_ratio = attacker_ratio
        self.no_mitigation = no_mitigation         # NUOVO v6.7

        print(
            f"\n[CONFIG] Nodi (Modello Alpha+Beta) | Deployment: {self.deployment} "
            f"| Scenario: {self.scenario} | Noise: {noise*100:.0f}%"
            + (" | *** NO MITIGATION ***" if no_mitigation else "")  # NUOVO v6.7
        )
        print(f"  - Server Legittimi : {num_servers - num_malicious_servers}")
        print(f"  - Server Malevoli  : {num_malicious_servers} (Attack: {self.attack})")
        if attacker_ratio is not None:
            print(f"  - % Malevoli       : {attacker_ratio*100:.0f}%")
        print(f"  - Client           : {num_clients}")
        print(f"  - Durata           : {duration}s\n")


# ============= DELEGATES SMP =============
class ServerPairingDelegate(PairingDelegate):
    def __init__(self, name, is_malicious=False, attack_type="LEGIT"):
        super().__init__(PairingDelegate.NO_OUTPUT_NO_INPUT)
        self.name = name
        self.is_malicious = is_malicious
        self.attack_type = attack_type
        self.pairing_attempt_count = 0

    async def accept(self) -> bool:
        if self.is_malicious and self.attack_type == "BRUTE":
            self.pairing_attempt_count += 1
            return self.pairing_attempt_count <= 3
        return True

    async def confirm(self) -> bool: return True
    async def compare_numbers(self, number, digits=6) -> bool: return True

class ClientPairingDelegate(PairingDelegate):
    def __init__(self, name, trust_manager):
        super().__init__(PairingDelegate.NO_OUTPUT_NO_INPUT)
        self.name = name
        self.trust_manager = trust_manager

    async def accept(self) -> bool: return True
    async def confirm(self) -> bool: return True
    async def compare_numbers(self, number, digits=6) -> bool: return True


# ============= ORCHESTRATORE =============
class NodeOrchestrator:
    def __init__(self, config: NodeConfig):
        self.config = config
        self.link = LocalLink()
        self.counter = 0

        self.uuids = {
            "service":   UUID("12345678-1234-5678-1234-56781234aaa0"),
            "public":    UUID("12345678-1234-5678-1234-56781234aaa1"),
            "protected": UUID("12345678-1234-5678-1234-56781234aaa2"),
            "critical":  UUID("12345678-1234-5678-1234-56781234aaa3"),
        }
        self.master_policy = {
            str(self.uuids["public"]):    {"required_level": 1, "bucket": "PUBLIC"},
            str(self.uuids["protected"]): {"required_level": 2, "bucket": "PROTECTED"},
            str(self.uuids["critical"]):  {"required_level": 4, "bucket": "CRITICAL"},
        }

        self.servers = {}
        self.clients = {}
        self.server_addresses = {}
        self.ground_truth = {}
        self.attack_strategies = {}
        self.trust_managers = {}
        self.client_audit_logs = defaultdict(list)
        self.interaction_counts = {}
        self.state_transitions = defaultdict(list)
        self.detection_times = defaultdict(dict)

        self.connection_lock = asyncio.Lock()
        self.sim_start_time = None

        self.cpu_sample_interval = 0.5
        self.cpu_samples = []
        self.cpu_monitor_task = None
        self._cpu_process = psutil.Process(os.getpid())

    async def _cpu_monitor_loop(self):
        while True:
            self.cpu_samples.append(self._cpu_process.cpu_percent(interval=None))
            await asyncio.sleep(self.cpu_sample_interval)

    def _start_cpu_monitoring(self):
        self.cpu_samples = []
        self._cpu_process.cpu_percent(interval=None)
        self.cpu_monitor_task = asyncio.create_task(self._cpu_monitor_loop())

    async def _stop_cpu_monitoring(self):
        if self.cpu_monitor_task:
            self.cpu_monitor_task.cancel()
            await asyncio.gather(self.cpu_monitor_task, return_exceptions=True)
            self.cpu_monitor_task = None

    def _compute_cpu_overhead(self):
        if not self.cpu_samples:
            return {"avg": 0.0, "min": 0.0, "max": 0.0, "samples": 0}
        return {
            "avg": round(sum(self.cpu_samples) / len(self.cpu_samples), 3),
            "min": round(min(self.cpu_samples), 3),
            "max": round(max(self.cpu_samples), 3),
            "samples": len(self.cpu_samples),
        }

    def _gen_addr(self) -> str:
        self.counter += 1
        return f"F0:AA:00:00:{self.counter:02X}:{self.counter:02X}"

    async def _create_server(self, name: str, addr_str: str,
                              is_malicious: bool, atk: str = "LEGIT") -> Device:
        ks = os.path.join(KEYSTORE_DIR, f"keystore_{name}.json")
        if not os.path.exists(ks):
            if is_malicious:
                with open(ks, "w") as f: json.dump({"DEFAULT": {}}, f)
            else: create_keystore(ks)

        ctrl = Controller(f"Ctrl_{name}", link=self.link)
        dev = Device(host=Host(ctrl, ctrl), name=name)
        dev.keystore = load_keystore("SERVER", ks)
        dev.static_address = Address(addr_str, Address.RANDOM_DEVICE_ADDRESS)
        dev.pairing_config_factory = lambda conn: PairingConfig(
            sc=True, mitm=not is_malicious, bonding=not is_malicious,
            delegate=ServerPairingDelegate(name, is_malicious, atk),
        )

        def make_reader(label):
            return lambda conn: f"DATA:{label}:{name}".encode()

        chars = [
            Characteristic(self.uuids["public"], Characteristic.READ,
                           Characteristic.READABLE,
                           CharacteristicValue(read=make_reader("PUB"))),
            Characteristic(self.uuids["protected"], Characteristic.READ,
                           Characteristic.READABLE | Characteristic.READ_REQUIRES_ENCRYPTION,
                           CharacteristicValue(read=make_reader("PROT")))
        ]
        crit_props = Characteristic.READABLE | Characteristic.READ_REQUIRES_ENCRYPTION
        if not is_malicious: crit_props |= Characteristic.READ_REQUIRES_AUTHENTICATION
        chars.append(Characteristic(self.uuids["critical"], Characteristic.READ,
                                    crit_props, CharacteristicValue(read=make_reader("CRIT"))))

        dev.add_service(Service(self.uuids["service"], chars))
        await dev.power_on()
        await dev.start_advertising(auto_restart=True,
                                    own_address_type=Address.RANDOM_DEVICE_ADDRESS)
        return dev

    async def setup_nodes(self):
        num_legit = self.config.num_servers - self.config.num_malicious_servers
        for i in range(num_legit):
            sid, addr = f"server_legit_{i:02d}", self._gen_addr()
            dev = await self._create_server(sid, addr, False)
            actual_addr = str(dev.random_address).split('/')[0].strip()
            self.servers[sid], self.server_addresses[sid] = dev, actual_addr
            self.ground_truth[actual_addr] = False
            self.attack_strategies[actual_addr] = "LEGIT"
            print(f"[{sid}] Advertising STARTED - {actual_addr} (Malevolo: False)", flush=True)
            await asyncio.sleep(0.15)

        profiles = self._build_attack_profiles()
        for i in range(self.config.num_malicious_servers):
            sid, addr = f"server_evil_{i:02d}", self._gen_addr()
            if self.config.scenario == "RANDOM" and self.config.attack == "ALL":
                atk = random.choice(["MITM", "DOS", "BRUTE", "DOWNGRADE"])
            else:
                atk = profiles[i % len(profiles)]
            dev = await self._create_server(sid, addr, True, atk)
            actual_addr = str(dev.random_address).split('/')[0].strip()
            self.servers[sid], self.server_addresses[sid] = dev, actual_addr
            self.ground_truth[actual_addr] = True
            self.attack_strategies[actual_addr] = self._make_strategy(atk)
            print(f"[{sid}] Advertising STARTED - {actual_addr} (Malevolo: True)", flush=True)
            await asyncio.sleep(0.15)

        for i in range(self.config.num_clients):
            cid = f"client_{i:02d}"
            tm = TrustManager()
            tm._state_change_callback = self._on_state_change
            tm.no_mitigation = self.config.no_mitigation   # NUOVO v6.7
            ks = os.path.join(KEYSTORE_DIR, f"keystore_{cid}.json")
            if not os.path.exists(ks): create_keystore(ks)
            ctrl = Controller(f"Ctrl_{cid}", link=self.link)
            dev = Device(host=Host(ctrl, ctrl), name=cid)
            dev.keystore = load_keystore("CLIENT", ks)
            dev.pairing_config_factory = lambda conn: PairingConfig(
                sc=True, mitm=True, bonding=True,
                delegate=ClientPairingDelegate(cid, tm)
            )
            await dev.power_on()
            self.clients[cid], self.trust_managers[cid] = dev, tm
            self.interaction_counts[cid] = {a: 0 for a in self.server_addresses.values()}

    def _build_attack_profiles(self) -> list:
        s = self.config.scenario
        a = self.config.attack

        if a != "ALL":
            return [a]

        if s == "BASELINE":    return ["LEGIT"]
        if s == "LOW_GRAVITY": return ["DOS", "BRUTE"]
        if s == "MED_GRAVITY": return ["DOWNGRADE"]
        if s == "HIGH_GRAVITY":return ["MITM"]
        if s == "MOSTLY_LOW":  return ["DOS", "BRUTE", "DOS", "BRUTE", "DOWNGRADE", "MITM"]
        if s == "MOSTLY_HIGH": return ["DOWNGRADE", "MITM", "DOWNGRADE", "MITM", "DOS", "BRUTE"]
        if s in ("HOMOGENEOUS", "COMBO"): return ["MITM", "DOS", "BRUTE", "DOWNGRADE"]
        if s == "RANDOM":      return ["MITM", "DOS", "BRUTE", "DOWNGRADE"]
        if s == "HETERO":      return ["HETERO"]   # NUOVO v6.7
        return ["MITM", "DOS", "BRUTE", "DOWNGRADE"]

    def _make_strategy(self, name: str):
        if name == "MITM":     return MitmAttack(warmup_threshold=3)
        if name == "DOS":      return DosAttack(warmup_threshold=3)
        if name == "BRUTE":    return BruteAttack(warmup_threshold=3)
        if name == "HETERO":   return HeteroAttack(warmup_threshold=3)  # NUOVO v6.7
        return DowngradeAttack(warmup_threshold=3)

    def _on_state_change(self, addr, old, new):
        if self.config.verbose:
            print(f"  -> [STATE CHANGE] {addr}: {old.name} -> {new.name}", flush=True)

    async def _perform_gatt_read(self, cid, connection, uuid, bucket) -> bool:
        tm = self.trust_managers[cid]
        try:
            addr = str(connection.peer_address).split('/')[0].strip()
            peer = connection.peer
            if not peer.services: await asyncio.wait_for(peer.discover_services(), timeout=5.0)
            chars = peer.get_characteristics_by_uuid(uuid)
            if not chars: return False
            await asyncio.wait_for(peer.read_value(chars[0]), timeout=5.0)
            tm.process_event(addr, category_id=1, is_violation=False)
            return True
        except: return False

    async def _simulate_client(self, cid: str, device: Device):
        tm, targets = self.trust_managers[cid], list(self.server_addresses.values())
        while True:
            random.shuffle(targets)
            for addr_str in targets:
                # NUOVO v6.7: con no_mitigation il check viene saltato
                # (il TrustManager non blocca mai, ma continua a calcolare)
                if not self.config.no_mitigation:
                    if not tm.can_access_bucket(addr_str, SecurityBucket.PUBLIC)[0]:
                        continue

                connection = None
                try:
                    target_addr = Address(addr_str, Address.RANDOM_DEVICE_ADDRESS)

                    async with self.connection_lock:
                        if self.config.verbose:
                            print(f"\n[{cid}] -> Tentativo connessione a {addr_str}...", flush=True)
                        connection = await asyncio.wait_for(
                            device.connect(target_addr), timeout=15.0
                        )

                    tm.register_client(addr_str, False, connection.encryption)
                    self.interaction_counts[cid][addr_str] += 1

                    try: await asyncio.wait_for(connection.pair(), timeout=10.0)
                    except: tm.report_security_failure(addr_str, "PAIRING_FAILED")

                    if self.config.noise > 0 and random.random() < self.config.noise:
                        if self.config.verbose:
                            print(f"  [NOISE] Sessione con {addr_str} disturbata", flush=True)
                        continue

                    strat = self.attack_strategies[addr_str]
                    if strat != "LEGIT" and strat.should_attack(
                            self.interaction_counts[cid][addr_str]):
                        await strat.execute(cid, addr_str, tm, connection)
                    else:
                        for u, b in [
                            (self.uuids["public"], SecurityBucket.PUBLIC),
                            (self.uuids["protected"], SecurityBucket.PROTECTED)
                        ]:
                            if tm.can_access_bucket(addr_str, b)[0]:
                                await self._perform_gatt_read(cid, connection, u, b)

                except (asyncio.TimeoutError, Exception) as e:
                    tm.report_security_failure(addr_str, "CONNECTION_TIMEOUT")
                    if self.config.verbose:
                        print(f"  [DEBUG] Errore con {addr_str}: {type(e).__name__} | {e!r}", flush=True)
                finally:
                    if connection:
                        try: await connection.disconnect()
                        except: pass
            await asyncio.sleep(1.0)

    async def run(self):
        await self.setup_nodes()
        self.sim_start_time = time.time()
        self._start_cpu_monitoring()
        client_tasks = [
            asyncio.create_task(self._simulate_client(cid, dev))
            for cid, dev in self.clients.items()
        ]
        try:
            await asyncio.wait_for(asyncio.gather(*client_tasks),
                                   timeout=self.config.duration)
        except asyncio.TimeoutError:
            pass
        finally:
            await self._stop_cpu_monitoring()
            res = self._compute_metrics()
            self._save_all_reports(res)
            print(f"\n[DONE] Accuracy: {res['accuracy']:.3f}")

    def _compute_metrics(self):
        total = len(self.ground_truth)
        TP = TN = FP = FN = 0
        tm = self.trust_managers["client_00"]
        for addr, is_mal in self.ground_truth.items():
            state = tm.client_states.get(
                addr, {"state": TrustState.VERIFIED}
            )["state"].name

        # Con no_mitigation il nodo non viene mai bloccato:
        # tutti i malevoli contano come FN indipendentemente
        # dallo stato calcolato (che serve solo per osservabilita')
            if self.config.no_mitigation:
                if is_mal:      FN += 1   # attacco completato indisturbato
                else:           TN += 1   # legittimo mai toccato
            else:
                det = state != "VERIFIED"
                if is_mal and det:           TP += 1
                elif not is_mal and not det: TN += 1
                elif not is_mal and det:     FP += 1
                else:                        FN += 1

        return {
            "accuracy":      round((TP + TN) / total, 3),
            "TP": TP, "TN": TN, "FP": FP, "FN": FN,
            "no_mitigation": self.config.no_mitigation,
            "cpu_overhead":  self._compute_cpu_overhead(),
        }

    def _save_all_reports(self, res):
        ts = datetime.now().strftime('%H%M%S')
        tag = "_noprotect" if self.config.no_mitigation else ""
        with open(os.path.join(TRUST_DIR, f"metrics_{ts}{tag}.json"), "w") as f:
            json.dump(res, f, indent=2)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-s", "--servers", type=int, default=15)
    parser.add_argument("-m", "--malicious", type=int, default=4)
    parser.add_argument("-c", "--clients", type=int, default=1)
    parser.add_argument("-d", "--duration", type=int, default=120)
    parser.add_argument("-a", "--attack", type=str, default="ALL",
                        choices=ATTACK_CHOICES)
    parser.add_argument("--scenario", type=str, default="COMBO",
                        choices=SCENARIO_CHOICES)
    parser.add_argument("--deployment", type=str, default="CUSTOM",
                        choices=["CUSTOM", "SMALL", "MEDIUM", "LARGE"])
    parser.add_argument("--attacker-ratio", type=float, choices=[0.3, 0.5, 0.7])
    parser.add_argument("--noise", type=float, default=0.0)
    parser.add_argument("-v", "--verbose", action="store_true")

    # NUOVO v6.7: scenario senza protezione
    parser.add_argument(
        "--no-mitigation",
        action="store_true",
        default=False,
        help=(
            "Disabilita il blocco del TrustManager. "
            "Il sistema calcola CV e Trust ma non blocca mai nessun nodo. "
            "Usato per misurare l'impatto degli attacchi senza protezione."
        )
    )

    args = parser.parse_args()

    total_servers = DEPLOYMENT_PRESETS.get(args.deployment.upper(), args.servers)
    if args.attacker_ratio is not None:
        malicious_servers = int(round(total_servers * args.attacker_ratio))
    else:
        malicious_servers = args.malicious
    malicious_servers = max(0, min(malicious_servers, total_servers))

    ensure_output_dirs()
    cfg = NodeConfig(
        total_servers,
        malicious_servers,
        args.clients,
        args.duration,
        args.verbose,
        10,
        args.attack,
        args.scenario,
        args.noise,
        deployment=args.deployment,
        attacker_ratio=args.attacker_ratio,
        no_mitigation=args.no_mitigation,   # NUOVO v6.7
    )
    await NodeOrchestrator(cfg).run()


if __name__ == "__main__":
    asyncio.run(main())
