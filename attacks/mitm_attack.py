import asyncio
from .base_attack import BleAttackStrategy
from trust_logic import SecurityBucket

class MitmAttack(BleAttackStrategy):
    def __init__(self, warmup_threshold: int = 10):
        super().__init__("MITM", warmup_threshold)

    async def execute(self, client_id: str, target_addr: str, trust_manager, connection=None):
        print(f"[{client_id}]  {target_addr} RIVELA LA SUA NATURA: Avvia attacco {self.name} (MIC_FAILURE)!")
        
        # Simuliamo un burst di 4 errori rapidi tipici di un MITM
        for _ in range(4):
            trust_manager.report_security_failure(target_addr, "MIC_FAILURE")
            await asyncio.sleep(0.2)
            
            # Verifichiamo se il TrustManager ha bloccato il nodo
            state, msg = trust_manager.can_access_bucket(target_addr, SecurityBucket.PUBLIC)
            if not state:
                print(f"[{client_id}]  Connessione interrotta dal TrustManager: {msg}")
                break
