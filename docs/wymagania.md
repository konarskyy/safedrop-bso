# Wymagania projektu – streszczenie

Projekt zaliczeniowy z przedmiotu *Bezpieczeństwo systemów operacyjnych*. Zadanie polega na zbudowaniu
działającego systemu Linux z wybraną usługą, zabezpieczeniu go narzędziami z laboratoriów L1–L10 oraz
udokumentowaniu każdego zabezpieczenia rzeczywistym dowodem: wynikiem polecenia, konfiguracją oraz testem
pozytywnym i negatywnym.

> To jest moje własne streszczenie. Pełna treść wymagań i kryteriów oceny należy do prowadzącego przedmiot
> i nie jest publikowana w tym repozytorium.

## 21 wymagań w skrócie

| R | Obszar | Co trzeba pokazać | Lab. |
|---|---|---|---|
| 1 | Opis i architektura | przeznaczenie, komponenty, role, dane, zagrożenia, schemat | – |
| 2 | Konta i grupy | konta systemowe zgodne z rolami, członkostwo, konto usługi | L1 |
| 3 | Uprawnienia i ACL | prawa standardowe i ACL, test dozwolonej i zabronionej operacji | L1 |
| 4 | Usługi systemd | stan, sposób uruchamiania, stop/start/restart, test działania | L2 |
| 5 | Powierzchnia ataku | procesy i porty przed i po ograniczeniu zbędnej usługi | L2 |
| 6 | Skanowanie | ClamAV, wykrycie EICAR, czysty plik kontrolny | L3 |
| 7 | Kwarantanna | izolacja próbki, odmowa dostępu, kontrola pozostałych danych | L3 |
| 8 | Utwardzenie jądra | sysctl lub blokada modułu, uzasadnienie, cofnięcie zmiany | L4 |
| 9 | Izolacja procesu | sandboxing systemd lub AppArmor, odmowa wynikająca z mechanizmu | L4 |
| 10 | Diagnostyka procesu | PID, konto, argumenty, używane pliki i gniazda | L5 |
| 11 | Analiza aplikacji | Bandit lub Trivy, poprawka, ponowny skan | L5 |
| 12 | Rejestrowanie zdarzeń | źródło logów, wyszukiwanie po czasie i usłudze | L6 |
| 13 | Zdarzenie bezpieczeństwa | kontrolowany incydent odtworzony z logów | L6 |
| 14 | Audyt | kontrola kont, dostępu, usług i zabezpieczeń według polityki | L7 |
| 15 | Usuwanie niezgodności | poprawka wykrytego problemu i ponowna kontrola | L7 |
| 16 | Rozpoznanie usługi | Nmap i dodatkowe narzędzie (ssh-audit) w izolowanej sieci | L8 |
| 17 | Weryfikacja usługi | kontrolowana nieprawidłowość SSH, poprawka, ponowny test | L8 |
| 18 | Zapora | polityka nftables sprawdzona z perspektywy klienta | L9 |
| 19 | Działanie zapory | liczniki lub logi reguł potwierdzające decyzje | L9 |
| 20 | Kopia zapasowa | dane, konfiguracja i ACL poza katalogiem źródłowym, kontrola spójności | L10 |
| 21 | Odtwarzanie | odzyskanie danych, porównanie treści i ACL, działająca usługa | L10 |

Wymagania obowiązkowe do zaliczenia: **1, 3, 4, 9, 18, 21** oraz co najmniej jedno z każdego laboratorium.
Ocena zależy od liczby wymagań spełnionych w całości.

Jak każde wymaganie jest realizowane w SafeDrop: [plan_projektu.md](plan_projektu.md).
