"""
Maxillian Modern Enterprise - Voice Security Assistant
-------------------------------------------------------
A consent-based local prototype.

What it does:
- Optional speech input/output for voice commands.
- Matches a phone number against contacts.csv.
- Logs call notes and message reports in a local SQLite database.
- Classifies message text using simple keyword rules.
- Provides safe account-recovery guidance.

What it does NOT do:
- Intercept calls or read private messages from other apps.
- Track a person's live location.
- Crack passwords, bypass authentication, or extract/decrypt fingerprints.

For real call/message integration, connect an authorized telephony or messaging
provider API and obtain the required user permissions.
"""

from __future__ import annotations

import csv
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CONTACTS_FILE = BASE_DIR / "contacts.csv"
DATABASE_FILE = BASE_DIR / "voice_security_logs.db"

# Optional voice packages:
#   pip install SpeechRecognition pyttsx3
# For microphone input, you may also need a microphone/audio backend
# supported by SpeechRecognition on your operating system.


def speak(text: str) -> None:
    """Speak text if pyttsx3 is installed; otherwise print it."""
    print(f"\nASSISTANT: {text}")
    try:
        import pyttsx3
        engine = pyttsx3.init()
        engine.say(text)
        engine.runAndWait()
    except Exception:
        # Text mode remains available if speech output is unavailable.
        pass


def listen(prompt: str = "Speak now, or type your response: ") -> str:
    """Try microphone speech recognition, then fall back to keyboard input."""
    try:
        import speech_recognition as sr

        recognizer = sr.Recognizer()
        with sr.Microphone() as source:
            speak("Listening.")
            recognizer.adjust_for_ambient_noise(source, duration=0.5)
            audio = recognizer.listen(source, timeout=5, phrase_time_limit=12)
        try:
            result = recognizer.recognize_google(audio)
            print(f"You said: {result}")
            return result.strip()
        except sr.UnknownValueError:
            speak("I could not understand that. Please type it.")
        except sr.RequestError:
            speak("Speech recognition is unavailable. Please type your response.")
    except Exception:
        pass

    return input(prompt).strip()


def normalize_phone(number: str) -> str:
    """Keep digits and a leading plus sign for straightforward matching."""
    number = number.strip()
    digits = re.sub(r"\D", "", number)
    if number.startswith("+"):
        return "+" + digits
    return digits


def ensure_contacts_file() -> None:
    if not CONTACTS_FILE.exists():
        with CONTACTS_FILE.open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["name", "phone", "notes"])
            writer.writerow(["Example Contact", "+254700000000", "Replace with a real saved contact"])
        speak(f"I created a sample contacts file at {CONTACTS_FILE.name}. Add your trusted contacts there.")


def load_contacts() -> list[dict[str, str]]:
    ensure_contacts_file()
    with CONTACTS_FILE.open("r", newline="", encoding="utf-8-sig") as file:
        return list(csv.DictReader(file))


def find_contact(phone: str) -> dict[str, str] | None:
    target = normalize_phone(phone)
    for contact in load_contacts():
        saved = normalize_phone(contact.get("phone", ""))
        if target and saved and target == saved:
            return contact
        # Kenya local-number convenience: 07XXXXXXXX and +2547XXXXXXXX.
        if target.startswith("0") and saved == "254" + target[1:]:
            return contact
        if target.startswith("254") and saved == "0" + target[3:]:
            return contact
    return None


def initialize_database() -> None:
    with sqlite3.connect(DATABASE_FILE) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                activity_type TEXT NOT NULL,
                phone_or_source TEXT,
                contact_name TEXT,
                details TEXT,
                classification TEXT
            )
        """)
        connection.commit()


def save_activity(activity_type: str, source: str, contact_name: str,
                  details: str, classification: str = "") -> None:
    with sqlite3.connect(DATABASE_FILE) as connection:
        connection.execute(
            """INSERT INTO activity
               (created_at, activity_type, phone_or_source, contact_name, details, classification)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (datetime.now().isoformat(timespec="seconds"), activity_type,
             source, contact_name, details, classification)
        )
        connection.commit()


def classify_message(message: str) -> str:
    """Basic local warning rules; this is not a guarantee that a message is safe."""
    text = message.lower()
    suspicious_terms = (
        "send password", "share your password", "verification code",
        "one-time password", "otp", "click this link", "urgent payment",
        "send money", "bank details", "account will be blocked",
    )
    if any(term in text for term in suspicious_terms):
        return "POTENTIALLY SUSPICIOUS - do not click links or share codes"
    return "No obvious warning keywords detected - still verify the sender"


def identify_caller() -> None:
    speak("Enter the phone number shown by your phone or authorized caller ID service.")
    phone = listen()
    contact = find_contact(phone)

    if contact:
        name = contact.get("name", "Saved contact")
        notes = contact.get("notes", "")
        speak(f"This number matches your saved contact, {name}.")
        if notes:
            speak(f"Contact note: {notes}")
    else:
        name = "Unknown / not in saved contacts"
        speak("This number is not in your saved contacts. I cannot verify who owns it.")

    details = listen("Add a call note, or press Enter to skip: ")
    save_activity("call_lookup", phone, name, details)
    speak("The caller lookup has been saved locally.")


def report_message() -> None:
    speak("Enter the sender's number or account label as displayed in your messaging app.")
    source = listen()
    speak("Read or type the message text you want me to check. Do not include passwords or one-time codes.")
    message = listen()
    classification = classify_message(message)

    contact = find_contact(source) if re.search(r"\d", source) else None
    name = contact.get("name", "") if contact else "Unverified sender"
    speak(classification)
    save_activity("message_review", source, name, message, classification)
    speak("The message review has been saved locally.")


def recovery_help() -> None:
    speak(
        "For a forgotten password, use the official Forgot Password option on the "
        "service or device, verify ownership, and set a new unique password. "
        "Never share a recovery code with anyone."
    )
    speak(
        "For a fingerprint problem, use the device's official PIN, password, or "
        "account recovery process, then remove and re-enrol the fingerprint in "
        "the device settings. Fingerprints cannot be decrypted to reveal a password."
    )


def show_recent_activity() -> None:
    with sqlite3.connect(DATABASE_FILE) as connection:
        rows = connection.execute(
            """SELECT created_at, activity_type, phone_or_source, contact_name, classification
               FROM activity ORDER BY id DESC LIMIT 10"""
        ).fetchall()

    if not rows:
        speak("There are no saved activity records yet.")
        return

    speak("Here are the ten most recent local records.")
    for created, kind, source, name, classification in rows:
        print(f"{created} | {kind} | {source} | {name} | {classification}")


def main() -> None:
    initialize_database()
    ensure_contacts_file()

    speak("Welcome to the Maxillian Modern Enterprise Voice Security Assistant.")
    while True:
        print("""
====== VOICE SECURITY ASSISTANT ======
1. Identify a caller using saved contacts
2. Review a message for common scam warning signs
3. Password and fingerprint recovery guidance
4. View recent local activity
5. Exit
======================================
""")
        choice = listen("Choose 1 to 5, or say the option name: ").lower()

        if choice in {"1", "caller", "identify caller", "identify a caller"}:
            identify_caller()
        elif choice in {"2", "message", "review message", "check message"}:
            report_message()
        elif choice in {"3", "recovery", "password recovery", "fingerprint recovery"}:
            recovery_help()
        elif choice in {"4", "logs", "activity", "recent activity"}:
            show_recent_activity()
        elif choice in {"5", "exit", "quit", "stop"}:
            speak("Goodbye. Your local activity log remains on this computer.")
            break
        else:
            speak("I did not recognize that option. Please choose from 1 to 5.")


if __name__ == "__main__":
    main()
