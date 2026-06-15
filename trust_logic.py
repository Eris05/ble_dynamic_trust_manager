"""
Modificato il 9/03/26
trust_logic.py - Modulo per la valutazione del Trust (Modello 2: Alpha/Beta Tabellare)
v3.2: Aggiunto flag no_mitigation per scenario senza protezione.
"""
import time
import collections
import json
from enum import Enum


class SecurityBucket(Enum):
    PUBLIC    = 1
    PROTECTED = 2
    CRITICAL  = 4


class TrustState(Enum):
    VERIFIED    = "VERIFIED"
    RESTRICTED  = "RESTRICTED"
    EXTERNAL    = "EXTERNAL"
    QUARANTINED = "QUARANTINED"


COSTS = {
    1: 1,
    2: 5,
    3: 15,
    4: 30,
}


class TrustManager:
    def __init__(self):
        self.client_states = {}
        self.stats = {
            'by_state': {s.name: 0 for s in TrustState},
            'incidents_by_gravity': {1: 0, 2: 0, 3: 0, 4: 0},
        }
        self._state_change_callback = None

        # FLAG NO_MITIGATION (v3.2)
        # Quando True, can_access_bucket() restituisce sempre Access Granted.
        # Il TrustManager continua a calcolare CV e Trust per osservabilita',
        # ma non blocca mai nessun nodo.
        # Usato per lo scenario "senza protezione" come baseline di confronto.
        self.no_mitigation = False

    def _init_node(self, mac_address: str):
        if mac_address not in self.client_states:
            self.client_states[mac_address] = {
                'history':      collections.deque(),
                'delta_t':      60.0,
                'delta_t_prev': 60.0,
                'cv':           0.0,
                'trust_score':  1.0,
                'state':        TrustState.VERIFIED,
            }
            self.stats['by_state']['VERIFIED'] += 1

    def _get_alpha_beta(self, cv: float):
        if cv < 0.10: return 1.30, 0.00
        if cv < 0.35: return 1.00, 0.00
        if cv < 0.50: return 0.50, 0.30
        return 0.20, 0.60

    def _update_state(self, trust: float) -> TrustState:
        if trust >= 0.80: return TrustState.VERIFIED
        if trust >= 0.50: return TrustState.RESTRICTED
        if trust >= 0.20: return TrustState.EXTERNAL
        return TrustState.QUARANTINED

    def register_client(self, mac_address: str, is_bonded: bool = False,
                        encryption_active: bool = False):
        self._init_node(mac_address)
        self._update_window_equation(mac_address)
        self.process_event(mac_address, category_id=1, is_violation=False)

    def _update_window_equation(self, mac_address: str):
        node = self.client_states[mac_address]
        alpha, beta = self._get_alpha_beta(node['cv'])
        new_delta = (alpha * node['delta_t']) + (beta * node['delta_t_prev'])
        new_delta = max(5.0, min(new_delta, 300.0))
        node['delta_t_prev'] = node['delta_t']
        node['delta_t'] = new_delta
        print(f"      -> [MATH] {mac_address} -> dt={node['delta_t']:.2f}s (a={alpha}, b={beta})")

    def report_security_failure(self, mac_address: str, failure_type: str, details=None):
        self._init_node(mac_address)
        category_id = 1
        if failure_type == "CONNECTION_TIMEOUT":        category_id = 1
        elif failure_type in ("PAIRING_FAILED","AUTH_FAILURE"): category_id = 2
        elif failure_type in ("INSUFFICIENT_ENCRYPTION","DOWNGRADE"): category_id = 3
        elif failure_type in ("MIC_FAILURE","KEY_MISSING"): category_id = 4
        self.stats['incidents_by_gravity'][category_id] += 1
        self.process_event(mac_address, category_id, is_violation=True)

    def process_event(self, mac_address: str, category_id: int, is_violation: bool):
        node = self.client_states[mac_address]
        current_time = time.time()
        cost = COSTS[category_id]
        node['history'].append((current_time, cost, is_violation))
        while node['history'] and (current_time - node['history'][0][0]) > node['delta_t']:
            node['history'].popleft()
        rho_viol = sum(c for t, c, v in node['history'] if v)
        rho_int  = sum(c for t, c, v in node['history'])
        node['cv']          = min(1.0, rho_viol / rho_int) if rho_int > 0 else 0.0
        node['trust_score'] = max(0.0, 1.0 - node['cv'])
        old_state = node['state']
        new_state = self._update_state(node['trust_score'])
        if old_state != new_state:
            self.stats['by_state'][old_state.name] -= 1
            self.stats['by_state'][new_state.name] += 1
            node['state'] = new_state
            if self._state_change_callback:
                try:
                    self._state_change_callback(mac_address, old_state, new_state)
                except Exception:
                    pass
        if is_violation:
            print(f"      -> [TRUST] {mac_address} -> "
                  f"Score={node['trust_score']:.3f} | CV={node['cv']:.3f} | Stato={node['state'].name}")

    def can_access_bucket(self, mac_address: str,
                          bucket: SecurityBucket) -> tuple[bool, str]:
        self._init_node(mac_address)

        # SCENARIO SENZA MITIGAZIONE: accesso sempre consentito
        if self.no_mitigation:
            return True, "Access Granted (no mitigation active)"

        # SCENARIO CON MITIGAZIONE (comportamento standard)
        state = self.client_states[mac_address]['state']
        if state == TrustState.QUARANTINED:
            return False, "QUARANTINED: connessione da terminare."
        if state == TrustState.EXTERNAL and bucket != SecurityBucket.PUBLIC:
            return False, f"EXTERNAL: accesso negato a {bucket.name}"
        if state == TrustState.RESTRICTED and bucket == SecurityBucket.CRITICAL:
            return False, "RESTRICTED: accesso negato a CRITICAL"
        return True, "Access Granted"

    def reset_N_fail_from_audit(self, mac_address: str, audit_passed: bool = True):
        if mac_address in self.client_states and audit_passed:
            self.process_event(mac_address, 1, False)

    def get_statistics(self):
        return self.stats

    def save_trust_report(self, filepath: str):
        serializable_data = {}
        for mac, data in self.client_states.items():
            serializable_data[mac] = {
                'trust_score': round(data['trust_score'], 3),
                'cv':          round(data['cv'], 3),
                'state':       data['state'].name,
                'delta_t':     round(data['delta_t'], 2),
            }
        try:
            with open(filepath, 'w') as f:
                json.dump(serializable_data, f, indent=4)
        except Exception as e:
            print(f"Errore salvataggio report trust: {e}")
