"""Classe astratta che definisce come deve comportarsi un attacco generico"""

import asyncio
from trust_logic import SecurityBucket

class BleAttackStrategy:
    def __init__(self, name: str, warmup_threshold: int = 3):
        self.name = name
        self.warmup_threshold = warmup_threshold # Numero di interazioni lecite prima di attaccare (Sleeper)

    async def execute(self, client_id: str, target_addr: str, trust_manager, connection=None):
        """Metodo astratto che deve essere implementato dai singoli attacchi."""
        raise NotImplementedError("L'attacco deve implementare il metodo execute.")

    def should_attack(self, interaction_count: int) -> bool:
        """Verifica se il warm-up è terminato e l'attacco può iniziare."""
        return interaction_count > self.warmup_threshold