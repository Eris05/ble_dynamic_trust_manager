# ble_dynamic_trust_manager
Dynamic Behavior-Based Trust Management System for Bluetooth Low Energy (BLE) Network Security under Zero-Trust Paradigms.

# Dynamic Trust Management System for BLE Network Security

Questo repository contiene il codice sorgente e la documentazione del sistema di **Trust Dinamico per la Sicurezza di Reti Bluetooth Low Energy (BLE)**, sviluppato come progetto accademico per l'esame di *Network Security* (A.A. 2025/2026).

Il sistema supera i limiti del tradizionale paradigma di sicurezza binario di BLE integrando una valutazione comportamentale continua dei nodi in logica **Zero-Trust**.

## 🚀 Panoramica del Progetto

Il cuore del progetto è il **TrustManager**, un motore deterministico basato su Python che monitora il traffico a livello HCI, SMP e GATT. Il sistema rileva anomalie o comportamenti malevoli, calcola un *Trust Score* dinamico e applica contromisure graduate (fino alla quarantena del dispositivo) riducendo drasticamente la superficie d'attacco.

### Caratteristiche Principali
* **Modello Matematico a Finestra Adattiva ($2^\circ$ ordine):** La finestra temporale ($\Delta_t$) si espande dinamicamente in condizioni di normalità per assorbire il rumore di rete (fino a 300s) e si contrae rapidamente al rilevamento di anomalie (fino a 5s) per mitigare attacchi tempestivi (es. *Sleeper Attacks*).
* **Asimmetria di Reputazione Intenzionale:** Il declassamento del trust è immediato in caso di minacce critiche, mentre il recupero della fiducia è deliberatamente lento e graduale.
* **Mappatura dei Costi Calibrata:** Matrice dei costi degli eventi avversariali ($C = \{1, 5, 15, 30\}$) ingegnerizzata tramite reverse-engineering degli standard industriali (**NIST SP 800-121 Rev. 2, ENISA, Bluetooth Core Spec 5.4**).
* **Simulazione Multi-Nodo Scalabile:** Orchestratore in grado di simulare deployment complessi (SMALL, MEDIUM, LARGE fino a 106 nodi) utilizzando lo stack BLE *Bumble*.

---

## 🛡️ Superficie di Attacco Mitigata

Il sistema è stato validato contro 4 scenari di minaccia principali:
1. **Denial of Service (DoS):** Generazione massiva di timeout di connessione (Costo 1).
2. **Brute Force / Dictionary Attack:** Tentativi ripetuti di pairing errati sul PIN (Costo 5).
3. **Downgrade Attack:** Tentativi di forzare la comunicazione in chiaro, es. famiglie KNOB/BLURtooth (Costo 15).
4. **Man-In-The-Middle (MITM):** Intercettazione attiva rilevata tramite crittografia compromessa (*MIC Failure*, Costo 30).

### Stati di Isolamento del Nodo (GATT Bucket Access)
* **VERIFIED (Trust > 0.80):** Accesso completo a tutti gli attributi GATT.
* **RESTRICTED (0.50 < Trust $\le$ 0.80):** Accesso negato ai livelli critici.
* **EXTERNAL (0.20 < Trust $\le$ 0.50):** Confinamento ai soli servizi pubblici non sensibili.
* **QUARANTINED (Trust $\le$ 0.20):** Terminazione immediata del link radio e blacklist permanente.

---

## 📂 Struttura del Codice

* `trust_logic.py`: Il motore principale. Gestisce la history del nodo, il calcolo delle equazioni alle differenze finite per $\Delta_t$ e le transizioni di stato.
* `base_attack.py`: Classe astratta per l'implementazione delle strategie d'attacco con pattern *Sleeper*.
* `brute_attack.py`, `dos_attack.py`, `downgrade_attack.py`, `mitm_attack.py`: Script che simulano le specifiche violazioni.
* `hetero_attack.py`: Strategia avanzata che randomizza tipo di attacco, timing e numero di eventi per simulare un attaccante adattivo reale.
* `multi_node_orchestrator.py`: Orchestratore della simulazione, setup dei nodi virtuali e raccolta delle metriche (Accuracy, F1-Score, utilizzo CPU).

---

## 📊 Risultati Sperimentali

La campagna sperimentale condotta su oltre 360 run ha dimostrato la robustezza del modello con **Accuracy = 1.000** e **F1-Score = 1.000** in tutti gli scenari con mitigazione attiva. 
* **Effetto Scala:** Nei deployment più grandi (LARGE), il sistema evidenzia un comportamento emergente che accelera del 34% il tempo di detection dei brute-force grazie all'accumulo simultaneo degli eventi avversariali.
* **Efficacia di Mitigazione:** Riduzione della finestra di esposizione ai nodi malevoli fino al 73% rispetto al protocollo BLE nativo non protetto.

---

## 👩‍💻 Autrici
* **Eliana Sposato**
* **Virginia Lizzi**
