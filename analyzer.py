import pyshark
import matplotlib.pyplot as plt
from collections import Counter
import datetime

# --- НАСТРОЙКИ ---
# УКАЖИТЕ ПУТЬ К ВАШЕМУ ФАЙЛУ
file_path = r'C:\forensic_hw\dns.cap'
# -----------------

print("[*] Начинаем анализ файла: {}".format(file_path))
print("[*] Это может занять некоторое время...")

# Словари для хранения данных
ip_counter = Counter()
dns_requests = []
timeline = []

try:
    # Открываем файл
    cap = pyshark.FileCapture(file_path, keep_packets=False)
    
    # Перебираем все пакеты
    for i, packet in enumerate(cap):
        if i % 10 == 0:
            print(f"[*] Обработано пакетов: {i}")
        
        # Извлекаем IP-адреса
        if hasattr(packet, 'ip'):
            src_ip = packet.ip.src
            dst_ip = packet.ip.dst
            ip_counter[src_ip] += 1
            ip_counter[dst_ip] += 1
        
        # Извлекаем DNS-запросы
        if hasattr(packet, 'dns'):
            if hasattr(packet.dns, 'qry_name'):
                dns_name = packet.dns.qry_name
                dns_requests.append(dns_name)
                # Сохраняем время
                if hasattr(packet, 'sniff_timestamp'):
                    timestamp = float(packet.sniff_timestamp)
                    dt = datetime.datetime.fromtimestamp(timestamp)
                    timeline.append(dt)
    
    cap.close()
    
except Exception as e:
    print(f"[!] Ошибка: {e}")
    print("[!] Проверьте правильность пути к файлу и установку tshark")
    exit()

# --- ВЫВОД РЕЗУЛЬТАТОВ ---
print("\n" + "="*50)
print("РЕЗУЛЬТАТЫ АНАЛИЗА")
print("="*50)

# Топ IP-адресов
print("\n--- Топ 10 IP-адресов ---")
for ip, count in ip_counter.most_common(10):
    print(f"{ip}: {count} пакетов")

# Список DNS-запросов
print("\n--- DNS-запросы ---")
unique_dns = set(dns_requests)
for dns in sorted(unique_dns):
    print(f"- {dns}")

# Сохраняем в файлы
with open('C:\\forensic_hw\\top_ips.txt', 'w', encoding='utf-8') as f:
    f.write("IP,Count\n")
    for ip, count in ip_counter.most_common():
        f.write(f"{ip},{count}\n")

with open('C:\\forensic_hw\\dns_queries.txt', 'w', encoding='utf-8') as f:
    f.write("DNS Query\n")
    for dns in sorted(unique_dns):
        f.write(f"{dns}\n")

print("\n[+] Файлы сохранены в C:\\forensic_hw\\")

# График
if len(timeline) > 1:
    print("\n[*] Строим график...")
    plt.figure(figsize=(10, 5))
    
    times_sorted = sorted(timeline)
    time_counts = Counter([dt.strftime('%H:%M:%S') for dt in times_sorted])
    
    sorted_times = sorted(time_counts.keys())
    counts = [time_counts[t] for t in sorted_times]
    
    plt.plot(sorted_times, counts, marker='o', color='b')
    plt.title('DNS запросы по времени')
    plt.xlabel('Время')
    plt.ylabel('Количество запросов')
    plt.xticks(rotation=45)
    plt.grid(True)
    plt.tight_layout()
    plt.savefig('C:\\forensic_hw\\dns_timeline.png')
    plt.show()
    print("[+] График сохранен")
else:
    print("\n[-] Недостаточно данных для графика")

print("\n[*] Анализ завершен!")