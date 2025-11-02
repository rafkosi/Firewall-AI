import pyshark
from collections import defaultdict, deque
import time
import vymgmt

#Definicja nazwy firewalla do auto blokowania, wraz z miernikiem czasu, interwałem dodawania oraz licznikiem pakietów
firewall_name = "Auto-Block"  
last_rule = 1
last_update_time = time.time() 
UPDATE_INTERVAL_SECONDS = 10
packets_received = 0

fifo_tables = defaultdict(lambda: deque(maxlen=5000)) #Tablica FIFO przechowująca pakie
capture = pyshark.LiveCapture(interface='eth5', bpf_filter='tcp port 80') #Przechwytywanie pakietów na urządzeniu

#Zdefiniowany centroid, określony na podstawie moinotorwanego ruchu na moim komputerze przy przeglądaniu internetu
#88.5 - pakiety na sekunde - wyliczone poprzez sumę wszystkich pakietów / czas (59,515 pakietów ÷ 1802.383432 sekund = 88.5 PPS)
#90358.0 - bajty na sekunde- wyliczone poprzez sumę wszystkich bajtów / czas (162,853,410 bajtów ÷ 1,802.383432 sekund = 90,358 BPS)
#6.0 - różnorodność występowania flag w pakietach - parametr dodatkowy do logiki rozytej, określna monotoniczność w ruchu
centroid = [88.5, 90358.0, 6.0]

#tablice przechowujące dane - nie wykorzystywane - możliwe stworzenie zestawienia końcowego
ip_table = set()
ip_pps_table = {}
ip_full_table = {}
ip_blocked_table = set()

# Dodajemy słownik do przechowywania ostatniego poziomu dla IP
ip_last_level = {}

#Funkcja usuwa zbędne IP, które znajdują się w tablicy dłużej niż 10 sekund - optymalizacja działania kodu, dla wielu źródeł
def cleanup_inactive_ips():
    current_time = time.time()
    inactive_ips = []
    
    for ip, packets_queue in fifo_tables.items():
        if packets_queue:
            last_packet_time = packets_queue[-1]['timestamp']
            if current_time - last_packet_time > 10:
                inactive_ips.append(ip)
    
    for ip in inactive_ips:
        del fifo_tables[ip]
        print(f"Usunięto nieaktywne IP: {ip}")

#Funkcja "loguje się" do urządzenia z systemem vyos i tworzy regułę firewalla, następnie ją potwierdza, zapisuje i wylogowuje.
def block_ip_vymgmt(ip):
    global last_rule
    
    #Informacja zwrotna, że ip zostal juz zablokowany - debuger przy testowaniu kodu 
    if ip in ip_blocked_table:
        print(f"IP {ip} został już zablokowany")
        return
    
    try:
        #Logowanie i przejście do trybu konfiguracji
        vyos = vymgmt.Router('127.0.0.1', 'vyos', password='vyos')
        vyos.login()
        vyos.configure()
        
        last_rule += 1
        rule = str(last_rule)
        
        #Tworzenie reguły zgodnej ze składnią vyos
        vyos.set(f"firewall ipv4 forward filter rule {rule} action drop")
        vyos.set(f"firewall ipv4 forward filter rule {rule} source address {ip}")
        vyos.set(f"firewall ipv4 forward filter rule {rule} description 'Auto-Blocked {ip} auto'")
        
        #Zapisywanie i wyjście
        vyos.commit()
        vyos.save()
        vyos.exit()
        vyos.logout()

        #Feedback dotyczący skuteczności wprowadzenia reguły
        ip_blocked_table.add(ip)
        print(f"Zablokowano IP: {ip}")
    except Exception as e:
        print(f"Błąd blokowania - nie zablokowano adresu {ip}: {e}")    

#Funkcja obliczna metryki ruchu sieciowego
def calculate_metrics(packets_queue):
    if len(packets_queue) < 2: #Działanie możliwe dopiero od 2 pakietów w tablicy
        return 0, 0, 0
    
    timestamps = [] #Lista zbierająca znaczniki czasu
    total_size = 0 #Suma rozmiarów wszystkich pakietów
    flags_set= set() #Zbiór unikalnych flag
    
    for packet in packets_queue:
        timestamps.append(packet['timestamp']) #Dodawania pakietu do listy czasów
        total_size += int(packet['length']) #Dodawanie pakietu do łącznej sumy długości wszystkich pakietów
        
        if packet['flags'] != 'N/A':
            flags_set.add(packet['flags']) #Jeżeli w pakiecie widnieje flaga TCP, jest dodawana do zbioru

    if len(timestamps) >= 2: #Działanie wymagające conajmniej dwóch pakietów do obliczeń
        time_diff = max(timestamps) - min(timestamps) #Różnica między najnowszym, a najstarszym pakietem
        if time_diff > 0:
            pps = len(packets_queue) / time_diff #Obliczanie pakietów na sekundę
            bps = total_size / time_diff #Obliczanie bajtów na sekndę
        else:
            return 0, 0, 0
    else:
        pps = 0
        bps = 0
    
    variety = len(flags_set) #Różnorodność flag
    
    return pps, bps, variety

#Funkcja klasyfikuje ruch do zasad logiki rozmytej, oraz zabezpiecza przed wyzerowaniem centroidu
def fuzzy_logic(pps, bps, flags_variety):
    centroid_pps = max(centroid[0], 1.0)
    centroid_bps = max(centroid[1], 100.0) 
    centroid_variety = max(centroid[2], 1.0)
    
    #Oblicznanie odchylenia od aktualnego centroidu
    pps_deviation = abs(pps - centroid_pps) / centroid_pps
    bps_deviation = abs(bps - centroid_bps) / centroid_bps  
    variety_deviation = abs(flags_variety - centroid_variety) / centroid_variety

    # Łączenie wszystkich informacji w jeden wzkaźnik    
    weighted_deviation = (pps_deviation * 0.5 + bps_deviation * 0.3 + variety_deviation * 0.2)
    
    if weighted_deviation < 0.3: #Odchylenie < 30% 
        return 1
    elif weighted_deviation < 0.6: #Odchylenie 60-100%
        return 2
    elif weighted_deviation < 1.0: #Odchylenie 100-150%
        return 3
    elif weighted_deviation < 1.5: #Odchylenie > 150%
        return 4
    else:
        return 5

#Funkcja reagowania na zagrożenie
def action(src_ip, level, pps, size, variety):
    last_level = ip_last_level.get(src_ip, None) #Zwraca ostatni poziom klasyfikacji hosta
    if level != last_level: #Zwraca zmiane poziomu zagrożenia dla danego ip
        print(f"Wykryto ruch poziom {level} dla IP {src_ip}")
        ip_last_level[src_ip] = level

    if level == 2: #Dodaje ip do tablicy "podjerzanych"
        ip_table.add(src_ip)
        
    elif level == 3: #Dodaje ip do tablicy "podjerzanych" z licznikiem pakietów na sekundę
        ip_pps_table[src_ip] = pps

    elif level == 4: #Dodaje ip do tablicy "podjerzanych" ze wszystkiki parametrami
        ip_full_table[src_ip] = {'pps': pps, 'size': size, 'variety': variety}

    elif level == 5: #Blokuje adres IP
        print(f"Level 5: BLOKOWANIE IP {src_ip}!")
        block_ip_vymgmt(src_ip)    

#Funkcja aktualizowania centroidu
def update_centroid(pps, size, variety):
    global centroid #Odniesienie do globalnego centroidu
    weight = 0.001 #Waga nowych informacji
    #Powolne aktualizowanie centroidu - 99.9% starej wartości - Wykadnicza średnia krocząca
    centroid[0] = (1 - weight) * centroid[0] + weight * pps
    centroid[1] = (1 - weight) * centroid[1] + weight * size
    centroid[2] = (1 - weight) * centroid[2] + weight * variety

print("Rozpoczęto monitorowanie...")

#Główna pętla
for packet in capture.sniff_continuously(packet_count=None): #Rozpoczęcie przechwytywania pakietów
    if hasattr(packet, 'tcp') or not hasattr(packet, 'ip'): 
        try:
            src_ip = packet.ip.src #Separacja ip źródłowego
            if src_ip in ip_blocked_table:
                continue
            length = int(packet.length) #Separacja długości pakietu
            flags = str(packet.tcp.flags) if hasattr(packet.tcp, 'flags') else 'N/A' #Separacja flagi pakietu
                
            entry = { #Tworzenie wpisu z informacjami do analizy
                 'length': length, 
                'flags': flags, 
                'timestamp': packet.sniff_time.timestamp()
            }
            fifo_tables[src_ip].append(entry) #Dodawanie pakietu do tablicy fifo
                
            packets_received += 1 #Licznik pakietów
            current_time = time.time() #Aktualny czas
            time_since_update = current_time - last_update_time #Czas od ostatniej analizy


            #Warunek uruchomienia analizy co 10 sekund
            if (current_time - last_update_time >= UPDATE_INTERVAL_SECONDS and 
                packets_received > 0):
                    
                print(f"Rozpoczynam analizę. Pakietów przetworzonych: {packets_received}")
                last_update_time = current_time #Aktualizacja czasu od ostatniej analizy

                for ip, packets_queue in fifo_tables.items():
                    if len(packets_queue) >= 10: #Analizuje tylko wpisy dla danego ip, które powtórzyło się conajmniej 10 razy
                        pps, size, variety = calculate_metrics(packets_queue) #Oblicza metryki
                            
                        if pps > 0:  #Pomija wpsiy z zerowymi metrykami
                            update_centroid(pps, size, variety) #Aktualizacja centroidu
                            level = fuzzy_logic(pps, size, variety) #Określenie poziomu zagrożenia
                            action(ip, level, pps, size, variety) #Podjęcie działania
                    
                cleanup_inactive_ips() #czyszczenie nieaktywnych IP
                packets_received = 0 #Licznik pakietów do nowego cyklu analizy
                print(f"Analiza zakończona. Nowy centroid: {centroid}") #Informacja o nowym centroidzie

        except Exception as e: #Obsługa błędu
            print(f"Błąd przetwarzania pakietu: {e}")
            continue
