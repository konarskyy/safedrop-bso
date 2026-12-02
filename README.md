# SafeDrop – bezpieczny punkt przyjmowania plików (projekt BSO)

Partnerzy wgrywają pliki do SafeDrop przez HTTPS lub SFTP. Każdy plik jest automatycznie skanowany programem ClamAV, a pliki podejrzane trafiają do wydzielonej kwarantanny, zanim zostaną udostępnione dalej. Usługa działa na Ubuntu Server 26.04 LTS ARM64 w UTM.

*EN: SafeDrop is a secure file intake point. Partners upload files over HTTPS/SFTP, files are scanned by ClamAV and suspicious files are quarantined, running on hardened Ubuntu Server 26.04 LTS ARM64 in UTM.*

## Struktura repozytorium

- `docs/` – wymagania projektu i plan pracy
- `app/` – kod usługi przyjmowania plików
- `provision/` – skrypty pomocnicze do przygotowania środowiska (opcjonalne)
- `config/` – pliki konfiguracyjne w układzie docelowych ścieżek (config/etc/… → /etc/…)
- `scripts/` – skrypty pomocnicze, w tym `tests/`
- `evidence/RXX` – dowody dla wymagań R01–R21: polecenia, wyniki przed/po, raporty
- [Opis systemu do akceptacji](docs/opis_systemu.md)

## Status: w trakcie realizacji (XI 2026 – I 2027)

Dokumentacja:
- [Wymagania projektu](docs/wymagania.md)
- [Plan projektu](docs/plan_projektu.md)
