# Server TRC

Backend pentru aplicațiile TRC Client, TRC Șofer și TRC Admin
(curse în județul Bacău). Doar Python 3 standard library + SQLite,
fără dependențe externe.

## Deploy pe Render (plan gratuit)

1. Urcă acest folder într-un repo GitHub (public sau privat).
2. Pe render.com: **New → Blueprint**, alege repo-ul; Render citește
   `render.yaml` și creează serviciul `trc-server` (plan free,
   regiune Frankfurt).
   Alternativ, manual: **New → Web Service**, runtime **Python**,
   build command `true`, start command `python3 server.py`,
   plan **Free**, regiune **Frankfurt**, health check path `/api/health`.
3. Variabile de mediu: `TRC_DEV=1` (test — codul OTP apare în
   răspuns), `TRC_SECRET` (valoare aleatoare), `TRC_DB=/tmp/trc.db`.
   Render setează singur `PORT`.
4. După deploy, adresa publică e de forma
   `https://trc-server.onrender.com`. Verificare:
   `GET /api/health`. Adresa se pune în aplicații, în
   Cont → Server TRC.

Note pentru planul gratuit: serviciul adoarme după ~15 minute de
inactivitate (prima cerere după somn durează ~1 minut), iar discul
e efemer — datele de test se resetează la redeploy.

## Rulare locală

```bash
TRC_DEV=1 python3 server.py   # ascultă pe 0.0.0.0:8080
```
