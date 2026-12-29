# GitHub Auto Lab

Laboratorio indipendente: analizza software pubblico e verifica l'avvio minimo di distribuzioni ufficiali senza account commerciali.

## Da Android in 3 tocchi

1. Apri **[Actions → Auto Lab](https://github.com/GGIANLUCAA/github-auto-lab/actions/workflows/lab.yml)** dal browser, accedi a GitHub.
2. **Run workflow**, seleziona `all` oppure un progetto; scegli **preflight** (analisi) o **smoke** (analisi + test limitato). Per un nuovo URL: `custom` + campo repository, solo preflight.
3. Apri l'esecuzione e il riepilogo di ciascun job. Se Run workflow non compare, usa la modalità sito desktop.

| Progetto | Test massimo previsto |
|---|---|
| Crawl4AI | Download wheel, OSV, installazione ed estrazione CSS da HTML sintetico |
| Browser Use | Download wheel, OSV, import API Browser e Agent senza rete |
| Trendspyg | Download wheel, OSV, diff e filtro trend sintetici di gioielli |
| n8n | Immagine ufficiale, Trivy, CLI --version e richiesta locale /healthz offline |
| Activepieces | Immagine ufficiale, Trivy, verifica runtime Node offline |
| Postiz | Immagine ufficiale, Trivy, verifica runtime Node offline |

**Non è una certificazione:** PASS_LIMITED significa esclusivamente che il probe dichiarato è passato. I test su pacchetti pubblicati e immagini non dimostrano corrispondenza con il commit del sorgente. Nessuna prova di browser reale, API, account social, database completi, servizi live, risultati commerciali o compatibilità Android nativa. Nuovi repository restano in sola analisi finché non viene revisionato un adattatore.

## Sicurezza e limiti

- Analisi GitHub API pubblica: commit, licenza, archivio, file manifest, pattern di rischio, dipendenze dirette con versione esatta tramite OSV. Non è analisi completa del codice o scan di tutti i lockfile.
- Per Python solo wheel dal registry ufficiale, controllo OSV transitive prima dell'installazione. Se fallisce la scansione, non esegue il codice.
- Immagini ufficiali risolte a digest, scanner Trivy separato, blocco HIGH/CRITICAL. Anche uno scan senza finding non prova che il codice sia sicuro.
- Esecuzione container non-root, nessuna rete durante il probe, nessun accesso al socket Docker, nessun token/secret passato, root filesystem in sola lettura, CPU/memoria/PID limitati. Download e scanner hanno accesso alla rete; mai eseguire un Dockerfile arbitrario.
- Nessun trigger su push, PR o cron; dispatch manuale sulla main pubblica. Standard runner Linux; massimo due test simultanei, 15 minuti per job, nessun artifact o cache GitHub. I dati dei report sono pubblici: non inserire URL privati, token o dati aziendali.
- I sei smoke test testano distribuzioni correnti e possono bloccarsi per vulnerabilità, rate limit, dipendenze o timeout. INCOMPLETE non equivale a incompatibilità.
- Codespaces: configurazione per modificare il laboratorio, non per eseguire codice non fidato. Non crearne uno prima di aver verificato quota residua e hard stop a 0 nella pagina [Billing](https://github.com/settings/billing). Arresta e cancella il codespace dopo l'uso per evitare consumo di storage. Actions è la strada consigliata e non richiede Codespaces.

## Diagnostica v2

I log mostrano un record strutturato AUTO_LAB_REPORT con il motivo del blocco (source/distribution/image scan), ID delle vulnerabilità note, fase tecnica fallita e categoria diagnostica. I messaggi grezzi dei processi non vengono pubblicati. Trivy usa cache separata su disco con UID non-root del runner, stdout JSON separato da stderr e limite di lettura 24 MB. Gli errori HTTP riportano il servizio e codice, con un solo retry per 502/503/504 o 429 con Retry-After breve. Il probe n8n controlla un servizio locale senza pubblicare porte.

## Stati

PREFLIGHT_ONLY = analisi terminata (leggere stato scan); PASS_LIMITED = probe riuscito; BLOCKED_SECURITY = finding o scansione preliminare non disponibile; INCOMPLETE = controllo non concluso. Stato di workflow rosso può quindi essere un blocco protettivo, non necessariamente un difetto del software.

## Verifica del laboratorio

`python3 -m unittest -v test_lab`

I test funzionali sono sintetici e non dimostrano operatività con Google Trends, cataloghi o piattaforme social in produzione.

I workflow non ricevono credenziali commerciali. Non collegare segreti al repository.
