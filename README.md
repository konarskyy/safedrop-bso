# SafeDrop – bezpieczny punkt przyjmowania plików (projekt BSO)

Partnerzy wgrywają pliki do SafeDrop przez HTTPS lub SFTP. Każdy plik jest automatycznie skanowany programem ClamAV, a pliki podejrzane trafiają do wydzielonej kwarantanny, zanim zostaną udostępnione dalej. Usługa działa na utwardzonym Ubuntu Server 24.04 ARM64, uruchomionym w UTM.

*EN: SafeDrop is a secure file intake point. Partners upload files over HTTPS/SFTP, files are scanned by ClamAV and suspicious files are quarantined, running on hardened Ubuntu Server 24.04 ARM64 in UTM.*

## Struktura repozytorium

- `docs/` – wymagania projektu i plan pracy
- `app/` – kod usługi przyjmowania plików
- `provision/` – skrypty automatycznej konfiguracji systemu
- `config/` – konfiguracje: `systemd/`, `nginx/`, `ssh/`, `nftables/`, `sysctl/`
- `scripts/` – skrypty pomocnicze, w tym `tests/`
- `evidence/RXX` – dowody spełnienia wymagań R01–R21 (wyniki poleceń, logi, raporty)

## Status: w trakcie realizacji (XI 2026 – I 2027)

Dokumentacja:
- [Wymagania projektu](docs/wymagania.md)
- [Plan projektu](docs/plan_projektu.md)
