"""
hetero_attack.py — Attacco Eterogeneo
======================================
Ogni nodo malevolo sceglie casualmente il tipo di violazione
ad ogni evento, mescolando tutte e 4 le categorie di attacco.
Questo rompe il determinismo del pattern fisso e testa la robustezza
del TrustManager su comportamenti adattativi.

Aggiunto per soddisfare la richiesta del professore:
'simulazione in cui il nodo malevolo non esegue esattamente
lo stesso pattern'
"""

import asyncio
import random
from .base_attack import BleAttackStrategy
from trust_logic import SecurityBucket

# Tutti i failure type disponibili, con peso proporzionale al loro costo
# (più eventi critici = più peso, per simulare attaccanti intelligenti)
FAILURE_POOL = [
    "CONNECTION_TIMEOUT",       # cat 1, C=1  — comune
    "CONNECTION_TIMEOUT",       # ripetuto per aumentare probabilità
    "PAIRING_FAILED",           # cat 2, C=5
    "PAIRING_FAILED",
    "INSUFFICIENT_ENCRYPTION",  # cat 3, C=15
    "MIC_FAILURE",              # cat 4, C=30
]


class HeteroAttack(BleAttackStrategy):
    """
    Attacco eterogeneo: ogni esecuzione genera una sequenza casuale
    di eventi malevoli, variando tipo, numero e timing.
    Simula un attaccante adattivo che non segue un pattern fisso.
    """

    def __init__(self, warmup_threshold: int = 3):
        super().__init__("HETERO", warmup_threshold)

    async def execute(self, client_id: str, target_addr: str,
                      trust_manager, connection=None):
        print(f"[{client_id}] {target_addr} RIVELA LA SUA NATURA: "
              f"Avvia attacco {self.name} (pattern casuale)!")

        # Numero di eventi casuale tra 5 e 15
        n_events = random.randint(5, 15)

        for i in range(n_events):
            # Tipo di failure casuale ad ogni evento
            failure_type = random.choice(FAILURE_POOL)
            trust_manager.report_security_failure(target_addr, failure_type)

            # Sleep casuale tra 0.1s e 0.6s per simulare timing variabile
            await asyncio.sleep(random.uniform(0.1, 0.6))

            # Verifica se il TrustManager ha bloccato il nodo
            state, msg = trust_manager.can_access_bucket(
                target_addr, SecurityBucket.PUBLIC
            )
            if not state:
                print(f"[{client_id}] Connessione interrotta dal "
                      f"TrustManager dopo {i+1} eventi: {msg}")
                break
