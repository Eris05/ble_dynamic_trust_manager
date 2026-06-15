import asyncio
from .base_attack import BleAttackStrategy
from trust_logic import SecurityBucket

class DowngradeAttack(BleAttackStrategy):
    def __init__(self, warmup_threshold: int = 10):
        super().__init__("DOWNGRADE", warmup_threshold)

    async def execute(self, client_id: str, target_addr: str, trust_manager, connection=None):
        print(f"[{client_id}]  {target_addr} Avvia attacco {self.name} (INSUFFICIENT_ENCRYPTION)!")
        
        # Il downgrade solitamente viene rilevato con meno iterazioni perché è una violazione grave
        for _ in range(5):
            trust_manager.report_security_failure(target_addr, "INSUFFICIENT_ENCRYPTION")
            await asyncio.sleep(0.3)
            
            state, msg = trust_manager.can_access_bucket(target_addr, SecurityBucket.PUBLIC)
            if not state:
                print(f"[{client_id}] 🛡️ Connessione interrotta dal TrustManager: {msg}")
                break
