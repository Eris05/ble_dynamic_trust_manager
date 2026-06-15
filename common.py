import os
import json
import logging
from bumble.keys import JsonKeyStore, PairingKeys

# Cartelle di output ordinate
BASE_OUTPUT_DIR = "artifacts"
AUDIT_DIR = os.path.join(BASE_OUTPUT_DIR, "audit")
TRUST_DIR = os.path.join(BASE_OUTPUT_DIR, "trust")
CONFIG_DIR = os.path.join(BASE_OUTPUT_DIR, "config")
KEYSTORE_DIR = os.path.join(BASE_OUTPUT_DIR, "keystore")

POLICY_FILE = "policy_observed.json"


def ensure_output_dirs():
    """Crea le cartelle standard per audit, trust e config."""
    for folder in (AUDIT_DIR, TRUST_DIR, CONFIG_DIR, KEYSTORE_DIR):
        os.makedirs(folder, exist_ok=True)

# --- Logging ---
def setup_logging():
    # Configurazione base
    logging.basicConfig(level=logging.INFO)
    
    # Logger standard
    logging.getLogger("bumble").setLevel(logging.INFO)
    logging.getLogger("bumble.smp").setLevel(logging.INFO)
    
    # --- MODIFICA 2: Log Crittografia e Pacchetti ---
    # Abilitiamo il debug su Link e HCI per vedere i pacchetti e lo stato encryption
    logging.getLogger('bumble.link').setLevel(logging.INFO)
    logging.getLogger('bumble.att').setLevel(logging.INFO)
    logging.getLogger('bumble.hci').setLevel(logging.INFO) 
    
    # Riduciamo il livello di log per bumble.host per evitare WARNING/ERROR su HCI_COMMAND_DISALLOWED
    # (errore normale in contesti multi-client con connessioni concorrenti)
    logging.getLogger("bumble.host").setLevel(logging.CRITICAL)

# --- Keystore ---
def create_keystore(file_path):
    if not os.path.exists(file_path):
        print(f"Creando keystore {file_path}...")
        keystore = {"DEFAULT": {}}
        with open(file_path, "w") as f:
            json.dump(keystore, f, indent=4)

def check_keystore_format(file_path):
    try:
        with open(file_path, "r") as f:
            data = json.load(f)
        if "DEFAULT" in data:
            print(f"File {file_path} corretto")
            return True
        else:
            print(f"Formato errato: manca 'DEFAULT'")
            return False
    except Exception as e:
        print(f"Errore caricamento {file_path}: {e}")
        return False

def load_keystore(namespace, filename):
    return JsonKeyStore(namespace=namespace, filename=filename)

async def save_pairing_keys(keystore, addr, pairing_keys):
    """Aggiorna e salva le chiavi nel keystore"""
    await keystore.update(addr, pairing_keys)
    db, _ = await keystore.load()
    await keystore.save(db)


def save_policy_observations(policies, file_path=POLICY_FILE):
    """Memorizza le policy osservate sugli attributi."""
    try:
        if os.path.exists(file_path):
            with open(file_path, "r", encoding="utf-8") as f:
                current = json.load(f)
        else:
            current = []
    except Exception:
        current = []

    seen = {(item.get("uuid"), item.get("bucket")) for item in current}
    for item in policies:
        key = (item.get("uuid"), item.get("bucket"))
        if key not in seen:
            current.append(item)
            seen.add(key)

    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(current, f, indent=2)