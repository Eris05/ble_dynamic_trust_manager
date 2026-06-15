import asyncio
from .base_attack import BleAttackStrategy
from trust_logic import SecurityBucket

class BruteAttack(BleAttackStrategy):
    def __init__(self, warmup_threshold: int = 10):
        # Richiama il costruttore base passando il nome "BRUTE"
        super().__init__("BRUTE", warmup_threshold)

    async def execute(self, client_id: str, target_addr: str, trust_manager, connection=None):
        print(f"[{client_id}]  {target_addr} RIVELA LA SUA NATURA: Avvia attacco {self.name} (PAIRING_FAILED)!")
        
        # Simula 10 tentativi falliti di pairing in rapida successione
        for _ in range(10):
            trust_manager.report_security_failure(target_addr, "PAIRING_FAILED")
            await asyncio.sleep(0.5) # Pausa leggermente più lunga per simulare l'handshake
            
            # Verifichiamo se l'equazione del TrustManager ha bloccato il nodo
            state, msg = trust_manager.can_access_bucket(target_addr, SecurityBucket.PUBLIC)
            if not state:
                print(f"[{client_id}]  Connessione interrotta dal TrustManager: {msg}")
                break
