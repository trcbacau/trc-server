#!/usr/bin/env python3
"""
Server TRC — etapa 1 (backend real, gata de găzduit online mai târziu).

Doar Python 3 standard library + SQLite: fără dependențe externe,
ca să poată rula pe aproape orice găzduire.

Pornire (dezvoltare locală, codul OTP apare în răspuns, marcat DEV):
    TRC_DEV=1 python3 server.py

Variabile de mediu:
    PORT             portul (implicit 8080)
    HOST             adresa de ascultare (implicit 0.0.0.0)
    TRC_DB           fișierul bazei de date (implicit trc.db lângă server)
    TRC_DEV          "1" = mod dezvoltare (cod OTP întors în răspuns;
                     NU folosiți în producție)
    TRC_SECRET       secret pentru hash-ul codurilor OTP (schimbați în producție)
    TRC_ADMIN_PHONES numere de telefon de admin, separate prin virgulă
                     (în producție, doar ele pot deveni admin)
    TRC_OSRM         "0"/"off"/"no"/"false" = dezactivează apelul OSRM
                     (implicit activ; testele îl dezactivează sau îl
                     înlocuiesc cu un mock prin TRC_OSRM_URL)
    TRC_OSRM_URL     baza serviciului OSRM (implicit
                     https://router.project-osrm.org)
    TRC_OSRM_TIMEOUT timeout OSRM în secunde (implicit 5)
    TRC_SMS_PROVIDER furnizor SMS OTP: "smso" activează SMSO;
                     gol/altceva = fără SMS (cod de test în răspuns)
    TRC_SMS_API_KEY  cheia API SMSO (din pagina Developers a contului);
                     fără cheie, codul rămâne de test în răspuns
    TRC_SMS_SENDER   ID-ul expeditorului SMSO (opțional; fără el,
                     serverul ia primul expeditor din cont, de obicei
                     numărul scurt comun gratuit)
    TRC_SMS_API_URL  baza API SMSO (implicit https://app.smso.ro;
                     doar pentru teste cu mock local)
    SMS-ul adevărat se trimite DOAR cu provider=smso + cheie setată
    și TRC_DEV oprit; altfel codul apare în răspuns (mod test),
    ca utilizatorul să nu fie blocat înainte de configurare.

Prețul cursei (calculat pe server, din distanța pe drumuri):
    preț = max(fare_<categorie>, distance_km * extra_per_km)
    (1.2.7: tarif unic peste tot în România, implicit 4 lei/km;
     fare_<categorie> e prețul minim al categoriei. included_km
     rămâne în setări doar pentru compatibilitate, nu mai intră
     în formulă.)
rotunjit la bani (2 zecimale, jumătate în sus). Distanța acceptată:
  - coordonatele trebuie să fie perechi complete în România
    (lat 43.5–48.3, lng 20.2–29.7); perechile incomplete sau din afara
    României sunt ignorate (salvate ca null), cursa se creează pe adresele
    text, la preț de bază;
  - distance_km trimisă de client e acceptată doar dacă e plauzibilă față
    de linia dreaptă dintre coordonate: între max(0, 0.8×linie − 0.5 km)
    și min(1000 km, 3×linie + 2 km); fără coordonate valide, distanța
    trimisă e ignorată (nu poate fi verificată);
  - dacă distanța lipsește sau e neplauzibilă, serverul cere ruta OSRM
    (profil driving); dacă OSRM eșuează: distanță falsă prea mică =>
    estimare linie dreaptă × 1.3 (plafon 1000 km), altfel preț de bază
    și distance_km/duration_min null în răspuns.
"""

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("TRC_DB", os.path.join(BASE_DIR, "trc.db"))
DEV_MODE = os.environ.get("TRC_DEV") == "1"
SECRET = os.environ.get("TRC_SECRET", "trc-secret-de-dezvoltare")
ADMIN_PHONES = {p.strip() for p in os.environ.get("TRC_ADMIN_PHONES", "").split(",") if p.strip()}

# Tokenul PUBLIC Mapbox (de client, pk.*): aplicația îl ia la pornire de la
# GET /api/config, ca să nu fie în APK/repo. Valoarea NU se loghează nicăieri.
MAPBOX_TOKEN = os.environ.get("MAPBOX_TOKEN", "").strip()

OTP_TTL_SECONDS = 300          # codul OTP e valabil 5 minute
SESSION_TTL_SECONDS = 30 * 24 * 3600  # sesiunea e valabilă 30 de zile
CATEGORIES = ("econom", "standard", "vip")
PAYMENTS = ("numerar", "card")

# Validarea coordonatelor / distanței (zona de lucru: toată România).
RO_LAT_MIN, RO_LAT_MAX = 43.5, 48.3    # limite plauzibile pentru România
RO_LNG_MIN, RO_LNG_MAX = 20.2, 29.7
MAX_DISTANCE_KM = 1000.0       # plafon rezonabil pentru o cursă în România
ROAD_FACTOR = 1.3              # estimare drum ≈ linie dreaptă × factor
MAX_DURATION_MIN = 600.0       # durată plauzibilă maximă (10 ore)

# OSRM public (profil driving). Dezactivabil / înlocuibil din mediu,
# ca testele să nu depindă de rețea (TRC_OSRM=0 sau TRC_OSRM_URL=mock).
OSRM_ENABLED = os.environ.get("TRC_OSRM", "1").strip().lower() \
    not in ("0", "off", "no", "false")
OSRM_BASE_URL = os.environ.get(
    "TRC_OSRM_URL", "https://router.project-osrm.org").rstrip("/")
try:
    OSRM_TIMEOUT = float(os.environ.get("TRC_OSRM_TIMEOUT", "5"))
except ValueError:
    OSRM_TIMEOUT = 5.0

# SMS OTP (SMSO). Inactiv fără provider + cheie sau în modul DEV:
# atunci codul de test apare în răspuns, ca până acum.
SMS_PROVIDER = os.environ.get("TRC_SMS_PROVIDER", "").strip().lower()
SMS_API_KEY = os.environ.get("TRC_SMS_API_KEY", "").strip()
SMS_SENDER = os.environ.get("TRC_SMS_SENDER", "").strip()
SMS_API_BASE = os.environ.get(
    "TRC_SMS_API_URL", "https://app.smso.ro").rstrip("/")
SMS_TIMEOUT = 15.0
_sms_sender_cache = None


def sms_enabled():
    """SMS adevărat doar configurat complet și în afara modului DEV."""
    return (not DEV_MODE) and SMS_PROVIDER == "smso" and bool(SMS_API_KEY)


def phone_e164(phone):
    """07xxxxxxxx -> +407xxxxxxxx; +40... rămâne; altfel +<cifre>."""
    if phone.startswith("+"):
        return phone
    if phone.startswith("0"):
        return "+40" + phone[1:]
    return "+" + phone


def _sms_request(method, path, form=None):
    data = urllib.parse.urlencode(form).encode() if form else None
    req = urllib.request.Request(SMS_API_BASE + path, data=data,
                                 method=method)
    req.add_header("X-Authorization", SMS_API_KEY)
    req.add_header("X-Source-App", "TRC/1.0")
    if data:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    with urllib.request.urlopen(req, timeout=SMS_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8", "replace") or "{}")


def sms_sender_id():
    """Expeditorul configurat sau primul din cont (număr scurt comun)."""
    global _sms_sender_cache
    if SMS_SENDER:
        return SMS_SENDER
    if _sms_sender_cache:
        return _sms_sender_cache
    senders = _sms_request("GET", "/api/v1/senders")
    if isinstance(senders, list) and senders:
        _sms_sender_cache = str(senders[0].get("id"))
        return _sms_sender_cache
    raise RuntimeError("contul SMSO nu are niciun expeditor")


def send_otp_sms(phone, code):
    """Trimite codul prin SMSO. Ridică excepție la eșec (fără cod/cheie
    în mesaj sau log)."""
    body = f"Codul tău TRC este {code}. Nu-l spune nimănui."
    result = _sms_request("POST", "/api/v1/send", {
        "to": phone_e164(phone),
        "sender": sms_sender_id(),
        "body": body,
        "type": "otp",
        "remove_special_chars": "1",
    })
    if not (isinstance(result, dict) and result.get("status") == 200):
        raise RuntimeError("furnizorul SMS a respins trimiterea")

DEFAULT_SETTINGS = {
    # Prețul minim pe categorie; peste el, tariful pe kilometru.
    "fare_econom": 8.60,
    "fare_standard": 9.70,
    "fare_vip": 9.70,
    "included_km": 0.0,         # nefolosit din 1.2.7 (compatibilitate)
    "extra_per_km": 4.00,       # compatibilitate (tariful Standard)
    "rate_econom": 3.30,        # 1.3.6: Econom+ 3,30 lei/km (decis de Lal)
    "rate_standard": 4.00,      # Standard 4,00 lei/km
    "rate_vip": 5.00,           # VIP 5,00 lei/km
    "commission_percent": 18.0,  # comisionul firmei, în procente
}


# ---------------------------------------------------------------- utilitare

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def money(value):
    """Rotunjire la bani (2 zecimale, jumătate în sus)."""
    return float(Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def otp_hash(phone, role, code):
    return hmac.new(SECRET.encode("utf-8"),
                    f"{phone}:{role}:{code}".encode("utf-8"),
                    hashlib.sha256).hexdigest()


def normalize_phone(raw):
    phone = re.sub(r"[\s\-()]", "", str(raw or ""))
    if not re.fullmatch(r"\+?\d{9,15}", phone):
        return None
    return phone


def haversine_km(lat1, lng1, lat2, lng2):
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlmb = math.radians(lng2 - lng1)
    a = math.sin(dphi / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dlmb / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


# ---------------------------------------------------------------- baza de date

def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _migrate_phone_role(conn):
    """Migrare: același telefon poate avea cont pe fiecare rol.

    Schema veche avea users.phone UNIQUE și otp_codes cu PK doar pe phone.
    Reconstruim tabelele păstrând datele, dacă detectăm schema veche.
    """
    def table_sql(name):
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
            (name,)).fetchone()
        return row[0] if row else ""

    conn.execute("PRAGMA foreign_keys=OFF")
    try:
        if "phone TEXT UNIQUE" in table_sql("users"):
            conn.executescript(
                """
                CREATE TABLE users_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    phone TEXT NOT NULL,
                    name TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL CHECK (role IN ('client','sofer','admin')),
                    created_at TEXT NOT NULL,
                    UNIQUE (phone, role)
                );
                INSERT INTO users_new(id, phone, name, role, created_at)
                    SELECT id, phone, name, role, created_at FROM users;
                DROP TABLE users;
                ALTER TABLE users_new RENAME TO users;
                """)
        otp_sql = table_sql("otp_codes")
        if otp_sql and "role" not in otp_sql:
            conn.executescript(
                """
                CREATE TABLE otp_codes_new (
                    phone TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'client',
                    code_hash TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (phone, role)
                );
                DROP TABLE otp_codes;
                ALTER TABLE otp_codes_new RENAME TO otp_codes;
                """)
        conn.commit()
    finally:
        conn.execute("PRAGMA foreign_keys=ON")


def _migrate_rides_columns(conn):
    """Migrare: coloane noi pe rides (coordonate, distanță, durată).

    Adaugă cu ALTER TABLE coloanele care lipsesc într-o bază veche,
    păstrând datele existente. distance_km rămâne NOT NULL DEFAULT 0
    (0 = necunoscută; în API se expune ca null), ca migrarea să nu
    ceară reconstruirea tabelei pe baza live.
    """
    columns = {r[1] for r in conn.execute("PRAGMA table_info(rides)")}
    if not columns:
        return  # tabela nu există încă; o creează init_db cu schema nouă
    additions = {
        "pickup_lat": "REAL", "pickup_lng": "REAL",
        "dropoff_lat": "REAL", "dropoff_lng": "REAL",
        "distance_km": "REAL NOT NULL DEFAULT 0",
        "duration_min": "REAL",
        # 1.7.5: de câte ori a anulat un șofer cursa (clientul trebuie
        # anunțat, chiar dacă a ratat starea „acceptată” cât a comutat
        # între aplicații pe același telefon).
        "driver_cancel_count": "INTEGER NOT NULL DEFAULT 0",
    }
    for name, decl in additions.items():
        if name not in columns:
            conn.execute(f"ALTER TABLE rides ADD COLUMN {name} {decl}")
    conn.commit()


def init_db():
    conn = connect()
    try:
        _migrate_phone_role(conn)
        _migrate_rides_columns(conn)
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phone TEXT NOT NULL,
                name TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL CHECK (role IN ('client','sofer','admin')),
                created_at TEXT NOT NULL,
                UNIQUE (phone, role)
            );
            CREATE TABLE IF NOT EXISTS otp_codes (
                phone TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'client',
                code_hash TEXT NOT NULL,
                expires_at REAL NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (phone, role)
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                expires_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS drivers (
                user_id INTEGER PRIMARY KEY REFERENCES users(id),
                car_model TEXT NOT NULL DEFAULT '',
                plate TEXT NOT NULL DEFAULT '',
                online INTEGER NOT NULL DEFAULT 0,
                lat REAL,
                lng REAL,
                location_updated_at TEXT
            );
            CREATE TABLE IF NOT EXISTS rides (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_id INTEGER NOT NULL REFERENCES users(id),
                driver_id INTEGER REFERENCES users(id),
                pickup_text TEXT NOT NULL,
                dropoff_text TEXT NOT NULL,
                pickup_lat REAL, pickup_lng REAL,
                dropoff_lat REAL, dropoff_lng REAL,
                category TEXT NOT NULL,
                payment TEXT NOT NULL,
                distance_km REAL NOT NULL DEFAULT 0,
                duration_min REAL,
                driver_cancel_count INTEGER NOT NULL DEFAULT 0,
                price REAL NOT NULL,
                commission REAL NOT NULL DEFAULT 0,
                tip REAL NOT NULL DEFAULT 0,
                rating INTEGER,
                status TEXT NOT NULL DEFAULT 'requested'
                    CHECK (status IN ('requested','accepted','arrived',
                                      'in_progress','completed','cancelled')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                completed_at TEXT
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ride_id INTEGER NOT NULL REFERENCES rides(id),
                sender_id INTEGER NOT NULL REFERENCES users(id),
                sender_role TEXT NOT NULL CHECK (sender_role IN ('client','sofer')),
                text TEXT NOT NULL,
                client_msg_id TEXT,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_ride_id
                ON messages(ride_id, id);
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value REAL NOT NULL
            );
            """
        )
        cols = [r[1] for r in conn.execute("PRAGMA table_info(messages)")]
        if cols and "client_msg_id" not in cols:
            conn.execute("ALTER TABLE messages ADD COLUMN client_msg_id TEXT")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_client_msg "
            "ON messages(ride_id, sender_id, client_msg_id) "
            "WHERE client_msg_id IS NOT NULL")
        # 1.3.6: dacă Admin schimbase tariful unic vechi (altul decât
        # implicitul 4,00), îl păstrăm pe toate categoriile, ca să nu
        # pierdem valoarea lui; altfel intră tarifele noi pe categorie.
        existing = {r[0]: r[1] for r in
                    conn.execute("SELECT key, value FROM settings")}
        old_rate = existing.get("extra_per_km")
        for key, value in DEFAULT_SETTINGS.items():
            if (key.startswith("rate_") and key not in existing
                    and old_rate is not None and old_rate != 4.0):
                value = old_rate
            conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)",
                         (key, value))
        # 1.2.7: tariful vechi implicit (2,50 lei/km peste primii 2 km)
        # devine tariful unic decis de Lal: 4 lei/km. Doar valoarea
        # implicită veche e migrată; o valoare schimbată din Admin
        # (alta decât 2,50) rămâne neatinsă.
        conn.execute(
            "UPDATE settings SET value = 4.0 "
            "WHERE key = 'extra_per_km' AND value = 2.5")
        conn.commit()
    finally:
        conn.close()


def get_settings(conn):
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    settings = dict(DEFAULT_SETTINGS)
    settings.update({r["key"]: r["value"] for r in rows})
    return settings


def compute_price(settings, category, distance_km):
    # 1.3.6: preț = max(minimul categoriei, km × tarif categorie):
    # Econom+ 3,30 / Standard 4,00 / VIP 5,00 lei/km, toată România.
    base = settings[f"fare_{category}"]
    rate = settings.get(f"rate_{category}", settings["extra_per_km"])
    return money(max(base, max(0.0, distance_km) * rate))


# ------------------------------------------------- distanță reală pe drumuri

def osrm_route(pickup_lat, pickup_lng, dropoff_lat, dropoff_lng):
    """Ruta OSRM (driving) între coordonate -> (distance_km, duration_min).

    Întoarce None dacă OSRM e dezactivat (TRC_OSRM=0) sau apelul eșuează
    din orice motiv (rețea, timeout, răspuns neașteptat). Funcție separată
    ca să poată fi mock-uită în teste (monkeypatch sau TRC_OSRM_URL).
    """
    if not OSRM_ENABLED:
        return None
    # OSRM așteaptă coordonatele în ordinea lng,lat.
    url = (f"{OSRM_BASE_URL}/route/v1/driving/"
           f"{pickup_lng:.6f},{pickup_lat:.6f};"
           f"{dropoff_lng:.6f},{dropoff_lat:.6f}?overview=false")
    request = urllib.request.Request(
        url, headers={"User-Agent": "TRC-server/1.0.2"})
    try:
        with urllib.request.urlopen(request, timeout=OSRM_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        route = data["routes"][0]
        return float(route["distance"]) / 1000.0, float(route["duration"]) / 60.0
    except Exception as err:  # rețea/timeout/JSON: cădem pe fallback, nu pe 500
        print(f"OSRM indisponibil: {err!r}", flush=True)
        return None


def _valid_duration(distance_km, duration_min):
    """Durata e păstrată doar dacă e plauzibilă pentru distanță."""
    if duration_min is None or not 0 < duration_min <= MAX_DURATION_MIN:
        return None
    if distance_km >= 0.5:
        speed_kmh = distance_km / (duration_min / 60.0)
        if not 2.0 <= speed_kmh <= 130.0:
            return None
    return round(duration_min, 1)


def _valid_ro_pair(lat, lng):
    return (lat is not None and lng is not None
            and RO_LAT_MIN <= lat <= RO_LAT_MAX
            and RO_LNG_MIN <= lng <= RO_LNG_MAX)


def resolve_distance_duration(p_lat, p_lng, d_lat, d_lng,
                              client_distance, client_duration):
    """Distanța (km) și durata (min) acceptate de server pentru o cursă.

    Întoarce (distance_km, duration_min), fiecare poate fi None (necunoscut
    -> preț de bază). Regulile sunt documentate în antetul fișierului.
    Coordonatele ajung aici deja normalizate (perechi complete în România
    sau None).
    """
    if not (_valid_ro_pair(p_lat, p_lng) and _valid_ro_pair(d_lat, d_lng)):
        # Fără coordonate verificabile, distanța/durata trimise de client
        # sunt ignorate: clientul nu-și poate face singur prețul.
        return None, None

    straight = haversine_km(p_lat, p_lng, d_lat, d_lng)
    lower = max(0.0, 0.8 * straight - 0.5)
    upper = min(MAX_DISTANCE_KM, 3.0 * straight + 2.0)

    if client_distance is not None and lower <= client_distance <= upper:
        distance = round(client_distance, 2)
        return distance, _valid_duration(distance, client_duration)

    # Distanță lipsă sau neplauzibilă: întrebăm OSRM.
    too_small = client_distance is not None and client_distance < lower
    route = osrm_route(p_lat, p_lng, d_lat, d_lng)
    if route is not None:
        distance, duration = route
        # Sanity-check lejer pe răspunsul OSRM (snap-ul pe drum poate
        # scurta puțin sub linia dreaptă, dar nu mult).
        if distance <= MAX_DISTANCE_KM \
                and distance >= max(0.0, 0.5 * straight - 0.5):
            distance = round(distance, 2)
            return distance, _valid_duration(distance, duration)

    if too_small:
        # Clientul a trimis o distanță falsă mică și OSRM nu răspunde:
        # estimăm din linia dreaptă, nu dăm cursa la preț de bază.
        return round(min(MAX_DISTANCE_KM, straight * ROAD_FACTOR), 2), None
    return None, None


# ---------------------------------------------------------------- serializare

def user_dict(row):
    return {"id": row["id"], "phone": row["phone"], "name": row["name"],
            "role": row["role"]}


def ride_dict(conn, row, viewer=None):
    ride = {k: row[k] for k in row.keys()}
    # Contract API: câmpurile de rută sunt mereu prezente, null dacă
    # necunoscute (în DB, distance_km = 0 înseamnă necunoscută).
    for field in ("pickup_lat", "pickup_lng", "dropoff_lat", "dropoff_lng",
                  "duration_min"):
        ride.setdefault(field, None)
    if not ride.get("distance_km"):
        ride["distance_km"] = None
    # 1.7.5: contorul anulărilor de șofer e mereu prezent (0 = niciuna),
    # ca clientul să poată anunța „Șoferul a anulat. Căutăm alt șofer.”
    ride["driver_cancel_count"] = ride.get("driver_cancel_count") or 0
    client = conn.execute("SELECT name, phone FROM users WHERE id = ?",
                          (row["client_id"],)).fetchone()
    ride["client_name"] = client["name"] if client else ""
    # Confidențialitate (cererea lui Lal): numărul CLIENTULUI nu se expune
    # niciodată șoferului (nici altcuiva prin cursă) — șoferul vorbește cu
    # clientul doar prin chat-ul din aplicație. Numărul ȘOFERULUI (de lucru)
    # se expune doar clientului cursei și doar cât cursa e activă
    # (acceptată/preluare/în cursă), pentru butonul „Sună șoferul".
    _active = row["status"] in ("accepted", "arrived", "in_progress")
    _show_driver_phone = bool(_active and viewer
                              and viewer["id"] == row["client_id"])
    ride["client_phone"] = ""
    ride["driver_name"] = ""
    ride["driver_phone"] = ""
    ride["driver_car"] = ""
    ride["driver_plate"] = ""
    # Poziția șoferului acestei curse (pentru client, în polling/istoric);
    # null cât timp cursa nu are șofer sau șoferul nu a trimis GPS.
    ride["driver_lat"] = None
    ride["driver_lng"] = None
    # Rezumat chat pentru badge-ul de mesaj nou din polling-ul /api/state
    # (fără să încărcăm mesajele la fiecare verificare de 3 secunde).
    ride["chat_last_message_id"] = None
    ride["chat_last_sender_id"] = None
    ride["chat_last_sender_role"] = None
    try:
        last_msg = conn.execute(
            """SELECT id, sender_id, sender_role FROM messages
               WHERE ride_id = ? ORDER BY id DESC LIMIT 1""",
            (row["id"],)).fetchone()
    except Exception:
        last_msg = None  # bază veche fără tabela messages (pre-init)
    if last_msg:
        ride["chat_last_message_id"] = last_msg["id"]
        ride["chat_last_sender_id"] = last_msg["sender_id"]
        ride["chat_last_sender_role"] = last_msg["sender_role"]
    if row["driver_id"]:
        d = conn.execute(
            """SELECT u.name, u.phone, dr.car_model, dr.plate, dr.lat, dr.lng
               FROM users u LEFT JOIN drivers dr ON dr.user_id = u.id
               WHERE u.id = ?""", (row["driver_id"],)).fetchone()
        if d:
            ride["driver_name"] = d["name"]
            ride["driver_phone"] = d["phone"] if _show_driver_phone else ""
            ride["driver_car"] = d["car_model"] or ""
            ride["driver_plate"] = d["plate"] or ""
            ride["driver_lat"] = d["lat"]
            ride["driver_lng"] = d["lng"]
    return ride


def driver_dict(row):
    return {
        "id": row["id"], "phone": row["phone"], "name": row["name"],
        "car_model": row["car_model"] or "", "plate": row["plate"] or "",
        "online": bool(row["online"]), "lat": row["lat"], "lng": row["lng"],
        "location_updated_at": row["location_updated_at"],
    }


DRIVER_SELECT = """
    SELECT u.id, u.phone, u.name, dr.car_model, dr.plate, dr.online,
           dr.lat, dr.lng, dr.location_updated_at
    FROM users u LEFT JOIN drivers dr ON dr.user_id = u.id
    WHERE u.role = 'sofer'
"""


# ---------------------------------------------------------------- handler HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "TRC/1.0.2"

    # -- infrastructură -----------------------------------------------------
    def log_message(self, fmt, *args):
        print(f"{self.address_string()} {fmt % args}", flush=True)

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_json(200, {"ok": True})

    def do_GET(self):
        self.handle_method("GET")

    def do_POST(self):
        self.handle_method("POST")

    def do_PUT(self):
        self.handle_method("PUT")

    def read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, "Corpul cererii nu este JSON valid.")
        if not isinstance(data, dict):
            raise ApiError(400, "Corpul cererii trebuie să fie un obiect JSON.")
        return data

    def current_user(self, conn):
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            raise ApiError(401, "Lipsește tokenul de sesiune.")
        token_hash = sha256_hex(auth[7:].strip())
        row = conn.execute(
            """SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ? AND s.expires_at > ?""",
            (token_hash, time.time())).fetchone()
        if not row:
            raise ApiError(401, "Sesiunea a expirat. Autentificați-vă din nou.")
        return row

    def require_role(self, user, *roles):
        if user["role"] not in roles:
            raise ApiError(403, "Nu aveți dreptul pentru această acțiune.")

    def handle_method(self, method):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        conn = connect()
        try:
            body = self.read_body() if method in ("POST", "PUT") else {}
            status, payload = self.route(conn, method, path, query, body)
            conn.commit()
            self.send_json(status, payload)
        except ApiError as err:
            conn.rollback()
            self.send_json(err.status, {"error": err.message})
        except Exception as err:  # nu lăsăm serverul să cadă pe o cerere
            conn.rollback()
            print(f"EROARE: {err!r}", flush=True)
            self.send_json(500, {"error": "Eroare internă de server."})
        finally:
            conn.close()

    # -- rutare -------------------------------------------------------------
    def route(self, conn, method, path, query, body):
        parts = [p for p in path.split("/") if p]

        if method == "GET" and path in ("/", "/api/health"):
            return 200, {"ok": True, "service": "TRC", "version": "1.0.2",
                         "dev_mode": DEV_MODE, "sms_enabled": sms_enabled(),
                         "mapbox_configured": bool(MAPBOX_TOKEN),
                         "time": now_iso()}

        # Public, fără autentificare: tokenul Mapbox e public (de client),
        # aplicația îl ia de aici la pornire. Nu logăm valoarea.
        if method == "GET" and path == "/api/config":
            return 200, {"mapbox_token": MAPBOX_TOKEN,
                         "mapbox_configured": bool(MAPBOX_TOKEN)}

        if method == "POST" and path == "/api/auth/request-code":
            return self.auth_request_code(conn, body)
        if method == "POST" and path == "/api/auth/verify":
            return self.auth_verify(conn, body)

        # De aici încolo, totul cere autentificare.
        user = self.current_user(conn)

        if method == "GET" and path == "/api/me":
            return 200, {"user": user_dict(user)}
        if method == "GET" and path == "/api/state":
            return self.state(conn, user, query)

        if method == "PUT" and path == "/api/driver/profile":
            return self.driver_profile(conn, user, body)
        if method == "POST" and path == "/api/driver/online":
            return self.driver_online(conn, user, body)
        if method == "POST" and path == "/api/driver/location":
            return self.driver_location(conn, user, body)
        if method == "GET" and path == "/api/driver/earnings":
            return self.driver_earnings(conn, user)
        if method == "GET" and path == "/api/driver/requests":
            return self.driver_requests(conn, user)

        if method == "POST" and path == "/api/rides":
            return self.ride_create(conn, user, body)
        if method == "GET" and path == "/api/rides":
            return self.rides_mine(conn, user)
        if len(parts) == 3 and parts[:2] == ["api", "rides"] and parts[2].isdigit():
            if method == "GET":
                return self.ride_get(conn, user, int(parts[2]))
        if len(parts) == 4 and parts[:2] == ["api", "rides"] and parts[2].isdigit():
            ride_id, action = int(parts[2]), parts[3]
            if method == "POST" and action in ("accept", "arrived", "start",
                                               "complete", "cancel", "rate"):
                return self.ride_action(conn, user, ride_id, action, body)
            if action == "messages" and method == "GET":
                return self.messages_list(conn, user, ride_id, query)
            if action == "messages" and method == "POST":
                return self.messages_create(conn, user, ride_id, body)

        if method == "GET" and path == "/api/admin/stats":
            return self.admin_stats(conn, user)
        if method == "GET" and path == "/api/admin/rides":
            return self.admin_rides(conn, user, query)
        if method == "GET" and path == "/api/admin/drivers":
            return self.admin_drivers(conn, user)
        if method == "GET" and path == "/api/admin/settings":
            self.require_role(user, "admin")
            return 200, {"settings": get_settings(conn)}
        if method == "PUT" and path == "/api/admin/settings":
            return self.admin_settings_update(conn, user, body)

        raise ApiError(404, "Ruta nu există.")

    # -- autentificare ------------------------------------------------------
    def auth_request_code(self, conn, body):
        phone = normalize_phone(body.get("phone"))
        if not phone:
            raise ApiError(400, "Număr de telefon invalid.")
        role = str(body.get("role") or "client").strip().lower()
        if role not in ("client", "sofer", "admin"):
            raise ApiError(400, "Rol invalid (client, sofer sau admin).")
        name = str(body.get("name") or "").strip()[:80]

        # Contul e identificat prin (telefon, rol): același număr poate
        # avea cont de client, de șofer și de admin.
        existing = conn.execute(
            "SELECT * FROM users WHERE phone = ? AND role = ?",
            (phone, role)).fetchone()
        if existing:
            if name and not existing["name"]:
                conn.execute("UPDATE users SET name = ? WHERE id = ?",
                             (name, existing["id"]))
        else:
            if role == "admin" and not DEV_MODE and phone not in ADMIN_PHONES:
                raise ApiError(403, "Conturile de admin se creează doar "
                                    "pentru numerele autorizate.")
            cur = conn.execute(
                "INSERT INTO users(phone, name, role, created_at) VALUES (?, ?, ?, ?)",
                (phone, name, role, now_iso()))
            if role == "sofer":
                conn.execute("INSERT INTO drivers(user_id) VALUES (?)",
                             (cur.lastrowid,))

        code = f"{secrets.randbelow(1000000):06d}"
        conn.execute(
            """INSERT INTO otp_codes(phone, role, code_hash, expires_at, attempts)
               VALUES (?, ?, ?, ?, 0)
               ON CONFLICT(phone, role) DO UPDATE SET
                   code_hash = excluded.code_hash,
                   expires_at = excluded.expires_at, attempts = 0""",
            (phone, role, otp_hash(phone, role, code),
             time.time() + OTP_TTL_SECONDS))

        if sms_enabled():
            try:
                send_otp_sms(phone, code)
            except Exception:
                # Fără cod/cheie în log; codul neexpediat se invalidează.
                conn.execute(
                    "DELETE FROM otp_codes WHERE phone = ? AND role = ?",
                    (phone, role))
                print("SMS OTP: trimiterea a eșuat", flush=True)
                raise ApiError(502, "Nu am putut trimite codul prin SMS. "
                                    "Verificați numărul și încercați din nou.")
            return 200, {"ok": True,
                         "message": "Codul a fost trimis prin SMS."}
        # Mod test (DEV sau SMS neconfigurat): codul apare în răspuns,
        # ca până acum, ca utilizatorul să nu fie blocat.
        payload = {"ok": True,
                   "message": "Codul de autentificare a fost trimis."}
        payload["dev_code"] = code
        payload["message"] = ("DEV: codul este întors în răspuns "
                              "(nu se trimite SMS încă).")
        return 200, payload

    def auth_verify(self, conn, body):
        phone = normalize_phone(body.get("phone"))
        code = str(body.get("code") or "").strip()
        if not phone or not code:
            raise ApiError(400, "Lipsește telefonul sau codul.")
        # Rolul poate lipsi (aplicațiile vechi nu-l trimit la verify):
        # atunci îl deducem din rândul OTP al cărui cod se potrivește.
        role = str(body.get("role") or "").strip().lower()
        if role and role not in ("client", "sofer", "admin"):
            raise ApiError(400, "Rol invalid (client, sofer sau admin).")
        if role:
            rows = conn.execute(
                "SELECT * FROM otp_codes WHERE phone = ? AND role = ?",
                (phone, role)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM otp_codes WHERE phone = ?",
                                (phone,)).fetchall()
        rows = [r for r in rows if r["expires_at"] >= time.time()]
        if not rows:
            raise ApiError(401, "Codul a expirat. Cereți un cod nou.")
        row = None
        for candidate in rows:
            if hmac.compare_digest(
                    candidate["code_hash"],
                    otp_hash(phone, candidate["role"], code)):
                row = candidate
                break
        if row is None:
            for candidate in rows:
                conn.execute(
                    "UPDATE otp_codes SET attempts = attempts + 1 "
                    "WHERE phone = ? AND role = ?",
                    (phone, candidate["role"]))
            conn.commit()
            if all(r["attempts"] >= 5 for r in rows):
                raise ApiError(429, "Prea multe încercări. Cereți un cod nou.")
            raise ApiError(401, "Cod greșit.")
        if row["attempts"] >= 5:
            raise ApiError(429, "Prea multe încercări. Cereți un cod nou.")
        role = row["role"]
        conn.execute("DELETE FROM otp_codes WHERE phone = ? AND role = ?",
                     (phone, role))
        user = conn.execute(
            "SELECT * FROM users WHERE phone = ? AND role = ?",
            (phone, role)).fetchone()
        if not user:
            raise ApiError(404, "Utilizatorul nu există.")
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions(token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (sha256_hex(token), user["id"], time.time() + SESSION_TTL_SECONDS))
        return 200, {"token": token, "user": user_dict(user)}

    # -- stare (polling) ----------------------------------------------------
    def state(self, conn, user, query=None):
        payload = {"user": user_dict(user), "time": now_iso(),
                   "active_ride": None, "pending_requests": [],
                   "nearby_drivers": []}
        if user["role"] == "client":
            row = conn.execute(
                """SELECT * FROM rides WHERE client_id = ?
                   AND status IN ('requested','accepted','arrived','in_progress')
                   ORDER BY id DESC LIMIT 1""", (user["id"],)).fetchone()
            if row:
                payload["active_ride"] = ride_dict(conn, row, user)
            payload["nearby_drivers"] = self._nearby_drivers(conn, query)
        elif user["role"] == "sofer":
            row = conn.execute(
                """SELECT * FROM rides WHERE driver_id = ?
                   AND status IN ('accepted','arrived','in_progress')
                   ORDER BY id DESC LIMIT 1""", (user["id"],)).fetchone()
            if row:
                payload["active_ride"] = ride_dict(conn, row, user)
            else:
                drv = conn.execute("SELECT online FROM drivers WHERE user_id = ?",
                                   (user["id"],)).fetchone()
                if drv and drv["online"]:
                    rows = conn.execute(
                        """SELECT * FROM rides WHERE status = 'requested'
                           ORDER BY id ASC LIMIT 20""").fetchall()
                    payload["pending_requests"] = [ride_dict(conn, r, user) for r in rows]
            payload["driver"] = self._driver_row(conn, user["id"])
        return 200, payload

    def _nearby_drivers(self, conn, query):
        """1.9.2 (Lal 2027-01-01 16:10: „nu vad soferii pe
        harta. Am lasat deschis telefonul de acasa cu app
        Sofer si nu-l vad pe harta”): soferul online isi
        trimitea GPS-ul la server, dar niciun raspuns catre
        client nu-l continea, deci Clientul nu avea ce
        desena. Acum /api/state da clientului soferii
        online cu GPS proaspat (sub 60 s), doar id + pozitie
        — fara telefon, fara nume (regula lui Lal ramane).
        Daca clientul isi trimite pozitia (?lat=&lng=),
        doar cei din 25 km; altfel toti cei proaspeti."""
        from datetime import timedelta
        fresh = (datetime.now(timezone.utc)
                 - timedelta(seconds=60)).isoformat(timespec="seconds")
        rows = conn.execute(
            """SELECT dr.user_id AS id, dr.lat, dr.lng,
                      dr.location_updated_at
               FROM drivers dr
               WHERE dr.online = 1 AND dr.lat IS NOT NULL
                 AND dr.lng IS NOT NULL
                 AND dr.location_updated_at >= ?
               ORDER BY dr.location_updated_at DESC LIMIT 50""",
            (fresh,)).fetchall()
        clat = clng = None
        try:
            clat = float((query or {}).get("lat", [None])[0])
            clng = float((query or {}).get("lng", [None])[0])
        except (TypeError, ValueError):
            clat = clng = None
        out = []
        for r in rows:
            if clat is not None and clng is not None and \
                    haversine_km(clat, clng, r["lat"], r["lng"]) > 25:
                continue
            out.append({"id": r["id"], "lat": r["lat"], "lng": r["lng"],
                        "location_updated_at": r["location_updated_at"]})
        return out

    def _driver_row(self, conn, user_id):
        row = conn.execute(DRIVER_SELECT + " AND u.id = ?", (user_id,)).fetchone()
        return driver_dict(row) if row else None

    # -- șofer --------------------------------------------------------------
    def _ensure_driver(self, conn, user):
        self.require_role(user, "sofer")
        conn.execute("INSERT OR IGNORE INTO drivers(user_id) VALUES (?)",
                     (user["id"],))

    def driver_profile(self, conn, user, body):
        self._ensure_driver(conn, user)
        name = str(body.get("name") or "").strip()[:80]
        car = str(body.get("car_model") or "").strip()[:80]
        plate = str(body.get("plate") or "").strip().upper()[:15]
        if name:
            conn.execute("UPDATE users SET name = ? WHERE id = ?",
                         (name, user["id"]))
        conn.execute("UPDATE drivers SET car_model = ?, plate = ? WHERE user_id = ?",
                     (car, plate, user["id"]))
        return 200, {"driver": self._driver_row(conn, user["id"])}

    def driver_online(self, conn, user, body):
        self._ensure_driver(conn, user)
        online = 1 if body.get("online") else 0
        conn.execute("UPDATE drivers SET online = ? WHERE user_id = ?",
                     (online, user["id"]))
        return 200, {"driver": self._driver_row(conn, user["id"])}

    def driver_location(self, conn, user, body):
        self._ensure_driver(conn, user)
        try:
            lat, lng = float(body["lat"]), float(body["lng"])
        except (KeyError, TypeError, ValueError):
            raise ApiError(400, "Lipsesc coordonatele GPS (lat, lng).")
        if not (-90 <= lat <= 90 and -180 <= lng <= 180):
            raise ApiError(400, "Coordonate GPS invalide.")
        conn.execute(
            """UPDATE drivers SET lat = ?, lng = ?, location_updated_at = ?
               WHERE user_id = ?""", (lat, lng, now_iso(), user["id"]))
        return 200, {"ok": True}

    def driver_requests(self, conn, user):
        self._ensure_driver(conn, user)
        rows = conn.execute(
            "SELECT * FROM rides WHERE status = 'requested' ORDER BY id ASC LIMIT 20"
        ).fetchall()
        return 200, {"requests": [ride_dict(conn, r, user) for r in rows]}

    def driver_earnings(self, conn, user):
        self._ensure_driver(conn, user)
        today = datetime.now(timezone.utc).date().isoformat()
        row = conn.execute(
            """SELECT COUNT(*) AS rides,
                      COALESCE(SUM(price), 0) AS gross,
                      COALESCE(SUM(commission), 0) AS commission,
                      COALESCE(SUM(tip), 0) AS tips,
                      COALESCE(SUM(CASE WHEN substr(completed_at, 1, 10) = ?
                                        THEN price - commission + tip ELSE 0 END), 0)
                          AS today_net
               FROM rides WHERE driver_id = ? AND status = 'completed'""",
            (today, user["id"])).fetchone()
        net = money(row["gross"] - row["commission"] + row["tips"])
        return 200, {"earnings": {
            "rides": row["rides"], "gross": money(row["gross"]),
            "commission": money(row["commission"]), "tips": money(row["tips"]),
            "net": net, "today_net": money(row["today_net"]),
        }}

    # -- curse --------------------------------------------------------------
    def ride_create(self, conn, user, body):
        self.require_role(user, "client")
        pickup = str(body.get("pickup_text") or "").strip()[:200]
        dropoff = str(body.get("dropoff_text") or "").strip()[:200]
        if not pickup or not dropoff:
            raise ApiError(400, "Lipsește locul de plecare sau destinația.")
        category = str(body.get("category") or "standard").strip().lower()
        if category not in CATEGORIES:
            raise ApiError(400, "Categorie invalidă (econom, standard sau vip).")
        payment = str(body.get("payment") or "numerar").strip().lower()
        if payment not in PAYMENTS:
            raise ApiError(400, "Plată invalidă (numerar sau card).")

        def number(name):
            """Câmp numeric opțional: absent -> None, malformat -> 400.

            Valorile numeric plauzibile/neplauzibile nu se resping aici;
            le judecă resolve_distance_duration (recalculare OSRM/fallback).
            """
            value = body.get(name)
            if value is None:
                return None
            if isinstance(value, bool):
                raise ApiError(400, f"Câmpul {name} este invalid.")
            try:
                value = float(value)
            except (TypeError, ValueError):
                raise ApiError(400, f"Câmpul {name} este invalid.")
            if not math.isfinite(value):
                raise ApiError(400, f"Câmpul {name} este invalid.")
            return value

        def coord_pair(lat_name, lng_name):
            """Pereche de coordonate validă pentru România, altfel (None, None).

            Perechile incomplete sau din afara României sunt ignorate
            (nu respingem cursa: adresele text rămân, prețul e cel de bază).
            """
            lat, lng = number(lat_name), number(lng_name)
            if _valid_ro_pair(lat, lng):
                return lat, lng
            return None, None

        p_lat, p_lng = coord_pair("pickup_lat", "pickup_lng")
        d_lat, d_lng = coord_pair("dropoff_lat", "dropoff_lng")
        client_distance = number("distance_km")
        client_duration = number("duration_min")

        active = conn.execute(
            """SELECT id FROM rides WHERE client_id = ?
               AND status IN ('requested','accepted','arrived','in_progress')""",
            (user["id"],)).fetchone()
        if active:
            raise ApiError(409, "Aveți deja o cursă activă.")

        # Distanța pe drumuri, validată/recalculată pe server (OSRM).
        distance, duration = resolve_distance_duration(
            p_lat, p_lng, d_lat, d_lng, client_distance, client_duration)

        settings = get_settings(conn)
        price = compute_price(settings, category, distance or 0.0)
        cur = conn.execute(
            """INSERT INTO rides(client_id, pickup_text, dropoff_text,
                   pickup_lat, pickup_lng, dropoff_lat, dropoff_lng,
                   category, payment, distance_km, duration_min, price,
                   status, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'requested', ?, ?)""",
            (user["id"], pickup, dropoff, p_lat, p_lng, d_lat, d_lng,
             category, payment, distance or 0.0, duration, price,
             now_iso(), now_iso()))
        row = conn.execute("SELECT * FROM rides WHERE id = ?",
                           (cur.lastrowid,)).fetchone()
        return 201, {"ride": ride_dict(conn, row, user)}

    def rides_mine(self, conn, user):
        if user["role"] == "client":
            rows = conn.execute(
                "SELECT * FROM rides WHERE client_id = ? ORDER BY id DESC LIMIT 50",
                (user["id"],)).fetchall()
        elif user["role"] == "sofer":
            rows = conn.execute(
                "SELECT * FROM rides WHERE driver_id = ? ORDER BY id DESC LIMIT 50",
                (user["id"],)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM rides ORDER BY id DESC LIMIT 50").fetchall()
        return 200, {"rides": [ride_dict(conn, r, user) for r in rows]}

    def _ride_or_404(self, conn, ride_id):
        row = conn.execute("SELECT * FROM rides WHERE id = ?", (ride_id,)).fetchone()
        if not row:
            raise ApiError(404, "Cursa nu există.")
        return row

    def ride_get(self, conn, user, ride_id):
        row = self._ride_or_404(conn, ride_id)
        if user["role"] != "admin" and user["id"] not in (row["client_id"],
                                                          row["driver_id"]):
            # Șoferii online pot vedea cererile neacceptate.
            if not (user["role"] == "sofer" and row["status"] == "requested"):
                raise ApiError(403, "Nu aveți acces la această cursă.")
        return 200, {"ride": ride_dict(conn, row, user)}

    def ride_action(self, conn, user, ride_id, action, body):
        row = self._ride_or_404(conn, ride_id)
        status = row["status"]

        if action == "accept":
            self._ensure_driver(conn, user)
            drv = conn.execute("SELECT online FROM drivers WHERE user_id = ?",
                               (user["id"],)).fetchone()
            if not drv or not drv["online"]:
                raise ApiError(409, "Trebuie să fiți online ca să acceptați curse.")
            busy = conn.execute(
                """SELECT id FROM rides WHERE driver_id = ?
                   AND status IN ('accepted','arrived','in_progress')""",
                (user["id"],)).fetchone()
            if busy:
                raise ApiError(409, "Aveți deja o cursă activă.")
            # Acceptare atomică: doar primul șofer câștigă cursa.
            cur = conn.execute(
                """UPDATE rides SET driver_id = ?, status = 'accepted',
                       updated_at = ?
                   WHERE id = ? AND status = 'requested'""",
                (user["id"], now_iso(), ride_id))
            if cur.rowcount == 0:
                raise ApiError(409, "Cursa a fost deja acceptată de alt șofer.")

        elif action in ("arrived", "start", "complete"):
            self.require_role(user, "sofer")
            if row["driver_id"] != user["id"]:
                raise ApiError(403, "Cursa aparține altui șofer.")
            transitions = {"arrived": ("accepted", "arrived"),
                           "start": ("arrived", "in_progress"),
                           "complete": ("in_progress", "completed")}
            expected, new_status = transitions[action]
            if status != expected:
                raise ApiError(409, f"Cursa nu poate trece din „{status}” "
                                    f"în „{new_status}”.")
            if action == "complete":
                settings = get_settings(conn)
                commission = money(row["price"] *
                                   settings["commission_percent"] / 100.0)
                conn.execute(
                    """UPDATE rides SET status = 'completed', commission = ?,
                           completed_at = ?, updated_at = ? WHERE id = ?""",
                    (commission, now_iso(), now_iso(), ride_id))
            else:
                conn.execute(
                    "UPDATE rides SET status = ?, updated_at = ? WHERE id = ?",
                    (new_status, now_iso(), ride_id))

        elif action == "cancel":
            if user["role"] == "client" and row["client_id"] == user["id"]:
                # 1.3.8: clientul poate anula în toate stările cursei,
                # inclusiv în cursă (cererea lui Lal, 2026-12-28).
                if status not in ("requested", "accepted", "arrived",
                                  "in_progress"):
                    raise ApiError(409, "Cursa nu mai poate fi anulată.")
                conn.execute(
                    """UPDATE rides SET status = 'cancelled', updated_at = ?
                       WHERE id = ?""", (now_iso(), ride_id))
            elif user["role"] == "sofer" and row["driver_id"] == user["id"]:
                # 1.7.4 (Lal, 2026-12-30): șoferul are buton „Anulează
                # comanda” în toate etapele cursei, inclusiv în cursă.
                if status not in ("accepted", "arrived", "in_progress"):
                    raise ApiError(409, "Cursa nu mai poate fi anulată.")
                # Șoferul renunță: cursa revine la cereri, pentru alt
                # șofer. 1.7.5: contorul crește, ca clientul să fie
                # anunțat la următoarea verificare, chiar dacă nu a
                # văzut niciodată starea „acceptată” (Lal, 2026-12-30:
                # „clientul nu a primit notificare. Apare doar acel
                # panou” de căutare).
                conn.execute(
                    """UPDATE rides SET driver_id = NULL, status = 'requested',
                           driver_cancel_count =
                               COALESCE(driver_cancel_count, 0) + 1,
                           updated_at = ? WHERE id = ?""",
                    (now_iso(), ride_id))
            else:
                raise ApiError(403, "Nu puteți anula această cursă.")

        elif action == "rate":
            self.require_role(user, "client")
            if row["client_id"] != user["id"]:
                raise ApiError(403, "Cursa aparține altui client.")
            if status != "completed":
                raise ApiError(409, "Nota se dă după terminarea cursei.")
            if row["rating"] is not None:
                raise ApiError(409, "Ați dat deja nota pentru această cursă.")
            try:
                stars = int(body.get("stars"))
                tip = money(float(body.get("tip") or 0))
            except (TypeError, ValueError):
                raise ApiError(400, "Nota sau bacșișul sunt invalide.")
            if not 1 <= stars <= 5:
                raise ApiError(400, "Nota trebuie să fie între 1 și 5 stele.")
            if tip < 0 or tip > 500:
                raise ApiError(400, "Bacșișul este invalid.")
            conn.execute(
                "UPDATE rides SET rating = ?, tip = ?, updated_at = ? WHERE id = ?",
                (stars, tip, now_iso(), ride_id))

        row = self._ride_or_404(conn, ride_id)
        return 200, {"ride": ride_dict(conn, row, user)}

    # -- chat Client <-> Șofer ----------------------------------------------
    CHAT_ACTIVE_STATUSES = ("accepted", "arrived", "in_progress")

    def _chat_ride(self, conn, user, ride_id):
        row = self._ride_or_404(conn, ride_id)
        if user["id"] not in (row["client_id"], row["driver_id"]):
            raise ApiError(403, "Nu aveți acces la chat-ul acestei curse.")
        return row

    @staticmethod
    def _message_dict(row):
        return {"id": row["id"], "ride_id": row["ride_id"],
                "sender_id": row["sender_id"],
                "sender_role": row["sender_role"],
                "text": row["text"], "created_at": row["created_at"]}

    def messages_list(self, conn, user, ride_id, query):
        self._chat_ride(conn, user, ride_id)
        raw_after = (query.get("after") or ["0"])[0]
        try:
            after = int(raw_after)
        except (TypeError, ValueError):
            raise ApiError(400, "Parametrul „after” este invalid.")
        if after < 0:
            raise ApiError(400, "Parametrul „after” este invalid.")
        rows = conn.execute(
            """SELECT * FROM messages WHERE ride_id = ? AND id > ?
               ORDER BY id ASC LIMIT 200""", (ride_id, after)).fetchall()
        messages = [self._message_dict(r) for r in rows]
        return 200, {"messages": messages,
                     "last_message_id": messages[-1]["id"] if messages else after}

    def messages_create(self, conn, user, ride_id, body):
        row = self._chat_ride(conn, user, ride_id)
        if row["status"] not in self.CHAT_ACTIVE_STATUSES:
            raise ApiError(409, "Chat-ul este disponibil doar în timpul cursei, "
                                "după ce șoferul a acceptat.")
        # Curățare: fără spații la capete, fără caractere de control
        # (păstrăm rândurile noi), maxim 500 de caractere.
        text = str(body.get("text") or "")
        text = "".join(ch for ch in text
                       if ch in "\n\t" or ord(ch) >= 32).strip()
        if not text:
            raise ApiError(400, "Mesajul este gol.")
        if len(text) > 500:
            raise ApiError(400, "Mesajul este prea lung (maxim 500 de caractere).")
        cmid = str(body.get("client_msg_id") or "").strip()[:80] or None
        if cmid:
            existing = conn.execute(
                """SELECT * FROM messages WHERE ride_id = ? AND sender_id = ?
                   AND client_msg_id = ?""", (ride_id, user["id"], cmid)).fetchone()
            if existing:
                return 200, {"message": self._message_dict(existing)}
        cur = conn.execute(
            """INSERT INTO messages(ride_id, sender_id, sender_role, text,
                   client_msg_id, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (ride_id, user["id"], user["role"], text, cmid, now_iso()))
        msg = conn.execute("SELECT * FROM messages WHERE id = ?",
                           (cur.lastrowid,)).fetchone()
        return 201, {"message": self._message_dict(msg)}

    # -- admin --------------------------------------------------------------
    def admin_stats(self, conn, user):
        self.require_role(user, "admin")
        today = datetime.now(timezone.utc).date().isoformat()
        rides_today = conn.execute(
            "SELECT COUNT(*) AS c FROM rides WHERE substr(created_at, 1, 10) = ?",
            (today,)).fetchone()["c"]
        completed_today = conn.execute(
            """SELECT COUNT(*) AS c, COALESCE(SUM(price), 0) AS gross,
                      COALESCE(SUM(commission), 0) AS commission,
                      COALESCE(SUM(tip), 0) AS tips
               FROM rides WHERE status = 'completed'
               AND substr(completed_at, 1, 10) = ?""", (today,)).fetchone()
        drivers_online = conn.execute(
            "SELECT COUNT(*) AS c FROM drivers WHERE online = 1").fetchone()["c"]
        drivers_total = conn.execute(
            "SELECT COUNT(*) AS c FROM users WHERE role = 'sofer'").fetchone()["c"]
        clients_total = conn.execute(
            "SELECT COUNT(*) AS c FROM users WHERE role = 'client'").fetchone()["c"]
        pending = conn.execute(
            "SELECT COUNT(*) AS c FROM rides WHERE status = 'requested'"
        ).fetchone()["c"]
        return 200, {"stats": {
            "rides_today": rides_today,
            "completed_today": completed_today["c"],
            "gross_today": money(completed_today["gross"]),
            "commission_today": money(completed_today["commission"]),
            "tips_today": money(completed_today["tips"]),
            "drivers_online": drivers_online,
            "drivers_total": drivers_total,
            "clients_total": clients_total,
            "pending_requests": pending,
        }}

    def admin_rides(self, conn, user, query):
        self.require_role(user, "admin")
        status = (query.get("status") or [""])[0]
        if status:
            rows = conn.execute(
                "SELECT * FROM rides WHERE status = ? ORDER BY id DESC LIMIT 100",
                (status,)).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM rides ORDER BY id DESC LIMIT 100").fetchall()
        return 200, {"rides": [ride_dict(conn, r, user) for r in rows]}

    def admin_drivers(self, conn, user):
        self.require_role(user, "admin")
        rows = conn.execute(DRIVER_SELECT + " ORDER BY u.id").fetchall()
        return 200, {"drivers": [driver_dict(r) for r in rows]}

    def admin_settings_update(self, conn, user, body):
        self.require_role(user, "admin")
        allowed = set(DEFAULT_SETTINGS.keys())
        for key, value in body.items():
            if key not in allowed:
                raise ApiError(400, f"Setarea „{key}” nu există.")
            try:
                value = float(value)
            except (TypeError, ValueError):
                raise ApiError(400, f"Valoarea pentru „{key}” este invalidă.")
            if value < 0 or (key == "commission_percent" and value > 100):
                raise ApiError(400, f"Valoarea pentru „{key}” este invalidă.")
            conn.execute(
                """INSERT INTO settings(key, value) VALUES (?, ?)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value""",
                (key, value))
        return 200, {"settings": get_settings(conn)}


def main():
    init_db()
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"Server TRC pornit pe http://{host}:{port} "
          f"(dev_mode={DEV_MODE}, db={DB_PATH})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Server oprit.")


if __name__ == "__main__":
    main()
