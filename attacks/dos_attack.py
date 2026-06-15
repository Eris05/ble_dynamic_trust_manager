import asyncio
from .base_attack import BleAttackStrategy
from trust_logic import SecurityBucket

class DosAttack(BleAttackStrategy):
    def __init__(self, warmup_threshold: int = 10):
        super().__init__("DOS", warmup_threshold)

    async def execute(self, client_id: str, target_addr: str, trust_manager, connection=None):
        print(f"[{client_id}] ⚠️ {target_addr} RIVELA LA SUA NATURA: Avvia attacco {self.name} (CONNECTION_TIMEOUT)!")
        
        for _ in range(15):
            trust_manager.report_security_failure(target_addr, "CONNECTION_TIMEOUT")
            await asyncio.sleep(0.1)
            
            state, msg = trust_manager.can_access_bucket(target_addr, SecurityBucket.PUBLIC)
            if not state:
                print(f"[{client_id}] 🛡️ Connessione interrotta dal TrustManager: {msg}")
                break
