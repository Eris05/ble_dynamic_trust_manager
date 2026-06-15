import os
import re
import csv
from glob import glob

def analizza_log(cartella_input="output_prompt_test/D_LARGE/SCENARIO_COMBO_NO_MITIGATION/LARGE_COMBO_NM_ratio_0.7"):
    # Verifica che la cartella esista
    if not os.path.exists(cartella_input):
        print(f" Errore: La cartella '{cartella_input}' non esiste!")
        return

    file_txt = glob(os.path.join(cartella_input, "*.txt"))
    if not file_txt:
        print(f" Nessun file .txt trovato nella cartella '{cartella_input}'.")
        return

    # Espressioni regolari
    re_adv = re.compile(r"\[(server_[^\]]+)\] Advertising STARTED - (F0:AA:00:00:[0-9A-F]{2}:[0-9A-F]{2}) \(Malevolo: (True|False)\)")
    re_math = re.compile(r"\[MATH\] (F0:AA:00:00:[0-9A-F]{2}:[0-9A-F]{2}) → Δt = ([0-9\.]+)s")
    re_trust = re.compile(r"\[TRUST\] (F0:AA:00:00:[0-9A-F]{2}:[0-9A-F]{2}) → Score=([0-9\.]+) \| CV=[0-9\.]+ \| Stato=([A-Z]+)")
    re_state = re.compile(r"\[STATE CHANGE\] (F0:AA:00:00:[0-9A-F]{2}:[0-9A-F]{2}): [A-Z]+ → ([A-Z]+)")

    dati_finali = []
    dati_storici = []

    print(f" Trovati {len(file_txt)} file. Inizio estrazione dati...")

    for f in file_txt:
        nome_file = os.path.basename(f)
        nodi = {}

        with open(f, 'r', encoding='utf-8') as file_in:
            for riga in file_in:
                # 1. Trova l'inizializzazione del nodo
                m_adv = re_adv.search(riga)
                if m_adv:
                    nome, mac, is_evil = m_adv.groups()
                    nodi[mac] = {
                        "Nome": nome,
                        "Malevolo": "SI" if is_evil == "True" else "NO",
                        "DeltaT": 0.0,
                        "Trust": 1.0,
                        "Stato": "VERIFIED",
                        "Eventi": 0,
                        "IsQuarantined": False  # <--- Nuova flag di controllo
                    }
                    continue

                # 2. Cattura i cambiamenti matematici (Delta T)
                m_math = re_math.search(riga)
                if m_math:
                    mac, dt = m_math.groups()
                    if mac in nodi and not nodi[mac]["IsQuarantined"]:
                        nodi[mac]["DeltaT"] = float(dt)
                        nodi[mac]["Eventi"] += 1
                        dati_storici.append([nome_file, nodi[mac]["Nome"], mac, nodi[mac]["Eventi"], nodi[mac]["DeltaT"], nodi[mac]["Trust"], nodi[mac]["Stato"]])
                    continue

                # 3. Cattura i cali di Trust Score
                m_trust = re_trust.search(riga)
                if m_trust:
                    mac, score, stato = m_trust.groups()
                    if mac in nodi and not nodi[mac]["IsQuarantined"]:
                        nodi[mac]["Trust"] = float(score)
                        nodi[mac]["Stato"] = stato
                        nodi[mac]["Eventi"] += 1
                        dati_storici.append([nome_file, nodi[mac]["Nome"], mac, nodi[mac]["Eventi"], nodi[mac]["DeltaT"], nodi[mac]["Trust"], nodi[mac]["Stato"]])

                        # Se entra in quarantena, blocchiamo ulteriori aggiornamenti per questo MAC
                        if stato == "QUARANTINED":
                            nodi[mac]["IsQuarantined"] = True
                    continue

                # 4. Cattura i cambi di Stato diretti
                m_state = re_state.search(riga)
                if m_state:
                    mac, stato = m_state.groups()
                    if mac in nodi and not nodi[mac]["IsQuarantined"]:
                        nodi[mac]["Stato"] = stato
                        nodi[mac]["Eventi"] += 1
                        dati_storici.append([nome_file, nodi[mac]["Nome"], mac, nodi[mac]["Eventi"], nodi[mac]["DeltaT"], nodi[mac]["Trust"], nodi[mac]["Stato"]])

                        # Se entra in quarantena, blocchiamo ulteriori aggiornamenti per questo MAC
                        if stato == "QUARANTINED":
                            nodi[mac]["IsQuarantined"] = True

        # Salva la "fotografia" finale dei nodi per questo specifico file
        for mac, info in nodi.items():
            dati_finali.append([
                nome_file, info["Nome"], mac, info["Malevolo"],
                info["DeltaT"], info["Trust"], info["Stato"], info["Eventi"]
            ])

    # Scrittura del CSV Riassuntivo (Finali)
    with open("tabella_nodi_finale.csv", "w", newline="", encoding="utf-8") as f_out:
        writer = csv.writer(f_out)
        writer.writerow(["File_Origine", "Nome_Nodo", "MAC_Address", "E_Malevolo", "DeltaT_Finale(s)", "Trust_Finale", "Stato_Finale", "Totale_Interazioni_Prima_Di_Quarantena"])
        writer.writerows(dati_finali)

    # Scrittura del CSV Storico (Evoluzione)
    with open("tabella_nodi_storico.csv", "w", newline="", encoding="utf-8") as f_out:
        writer = csv.writer(f_out)
        writer.writerow(["File_Origine", "Nome_Nodo", "MAC_Address", "Step_Temporale", "DeltaT", "Trust", "Stato"])
        writer.writerows(dati_storici)

    print(f" Analisi completata con successo!")
    print(f" Generati due file CSV:")
    print(f"  1) tabella_nodi_finale.csv")
    print(f"  2) tabella_nodi_storico.csv")

if __name__ == "__main__":
    analizza_log()
