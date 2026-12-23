from flask import Flask, request, jsonify
import subprocess
import re
import logging
import requests
from logging.handlers import RotatingFileHandler
import ipaddress
import os
import secrets
from dotenv import load_dotenv

from incident_ledger import dedupe_window_hours, ledger_from_env

load_dotenv()

# Initialize the Flask app
app = Flask(__name__)

# 1. Resilience: Set up Rotating Log Files (max 5MB per file, keep 3 backups)
log_formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
file_handler = RotatingFileHandler('webhook_defense.log', maxBytes=5*1024*1024, backupCount=3)
file_handler.setFormatter(log_formatter)
console_handler = logging.StreamHandler()
console_handler.setFormatter(log_formatter)

logger = logging.getLogger()
logger.setLevel(logging.INFO)
logger.addHandler(file_handler)
logger.addHandler(console_handler)

# 2. Security: Ensure API Key exists
def ensure_api_key(env=None, env_path=".env"):
    """Return the webhook API key, generating and persisting one if unset.

    The generated value is written to ``env_path`` only — it must never be
    logged. Log files get shared for debugging and are one careless
    ``git add`` away from publication; a key in the log defeats the
    authentication it is meant to provide.
    """
    env = os.environ if env is None else env
    api_key = env.get("WEBHOOK_API_KEY")
    if api_key:
        return api_key
    logger.warning("No WEBHOOK_API_KEY found in environment! Generating a secure random key...")
    api_key = secrets.token_urlsafe(32)
    # Append on its own line even if an existing .env lacks a trailing newline,
    # otherwise the key is glued onto the previous entry and never loads.
    prefix = ""
    if os.path.exists(env_path) and os.path.getsize(env_path) > 0:
        with open(env_path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            if f.read(1) != b"\n":
                prefix = "\n"
    with open(env_path, "a") as f:
        f.write(f"{prefix}WEBHOOK_API_KEY={api_key}\n")
    logger.info("Generated new API key and saved it to %s (value not logged).", env_path)
    return api_key


API_KEY = ensure_api_key()


def is_valid_ip(ip):
    """Validate that the provided string is a valid IP address.

    Only strings are accepted: ``ipaddress.ip_address`` also parses
    ints (``2130706433`` -> 127.0.0.1) and bools, but a JSON number
    is not an IP the firewall/ledger code can use — it used to pass
    validation here and then fail with a 500 downstream instead of
    the 400 a malformed payload deserves.
    """
    if not isinstance(ip, str):
        return False
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

# Persistent incident ledger: the node's memory of past decisions.
# Repeat webhooks for an IP blocked inside the suppression window are
# answered from the ledger alone — no VirusTotal quota, no firewall
# churn, no duplicate team alerts.
LEDGER = ledger_from_env()
DEDUPE_WINDOW_HOURS = dedupe_window_hours()

@app.route('/webhook', methods=['POST'])
def tines_webhook():
    # 3. Security: Authenticate the request
    provided_key = request.headers.get('x-api-key')
    if not provided_key or not secrets.compare_digest(provided_key.encode(), API_KEY.encode()):
        logger.warning(f"Unauthorized access attempt from {request.remote_addr}")
        return jsonify({"error": "Unauthorized"}), 401
        
    # silent=True: malformed JSON or a non-JSON body must get this API's
    # JSON 400 below, not Flask's default HTML 400/415 page. The payload
    # must also be an object: a JSON list/string containing "ip" used to
    # pass the membership check and then crash on data['ip'] with a 500.
    data = request.get_json(silent=True)

    if not isinstance(data, dict) or 'ip' not in data:
        logger.warning("Received invalid payload")
        return jsonify({"error": "Invalid payload, 'ip' field is required"}), 400
        
    malicious_ip = data['ip']
    
    if not is_valid_ip(malicious_ip):
        logger.warning(f"Received invalid IP address format: {malicious_ip}")
        return jsonify({"error": "Invalid IP format"}), 400
        
    logger.info(f"Received authenticated request to block IP: {malicious_ip}")

    # --- PHASE 5.5: LEDGER SUPPRESSION ---
    # Already blocked inside the suppression window? Answer from the
    # ledger and stop here: no VirusTotal call, no firewall work, no
    # second alert to the team.
    if LEDGER.was_blocked_within(malicious_ip, DEDUPE_WINDOW_HOURS):
        logger.info(f"Ledger: {malicious_ip} already blocked within {DEDUPE_WINDOW_HOURS}h window. Suppressing duplicate.")
        LEDGER.record(malicious_ip, "skipped_duplicate", detail="suppressed by incident ledger")
        return jsonify({"status": "skipped", "message": f"IP {malicious_ip} already blocked (incident ledger)"}), 200

    # --- PHASE 6: NATIVE THREAT INTELLIGENCE VERIFICATION ---
    vt_api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if vt_api_key:
        logger.info(f"Querying VirusTotal API to verify IP: {malicious_ip}")
        try:
            vt_response = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{malicious_ip}",
                headers={"x-apikey": vt_api_key},
                timeout=5
            )
            if vt_response.status_code == 200:
                stats = vt_response.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                malicious_score = stats.get('malicious', 0)
                if malicious_score == 0:
                    logger.warning(f"VirusTotal reported 0 malicious hits for {malicious_ip}. Block aborted (False Positive).")
                    LEDGER.record(malicious_ip, "aborted_safe", vt_score=0, detail="VirusTotal reported 0 malicious hits")
                    return jsonify({"status": "aborted", "message": f"IP {malicious_ip} was deemed safe by VirusTotal"}), 200
                else:
                    logger.info(f"VirusTotal confirmed {malicious_ip} is malicious (Score: {malicious_score}). Proceeding with block.")
            else:
                logger.warning(f"VirusTotal API returned {vt_response.status_code}. Bypassing verification.")
        except Exception as e:
            logger.error(f"VirusTotal API request failed: {e}. Bypassing verification.")
    else:
        logger.info("VIRUSTOTAL_API_KEY not found in .env. Skipping threat intelligence verification.")
    # --------------------------------------------------------
    
    try:
        import platform
        current_os = platform.system()
        
        if current_os == "Windows":
            rule_name = f"Block_SIEM_{malicious_ip}"
            
            # Prevent duplicate firewall rules on Windows
            check_cmd = ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"]
            check_result = subprocess.run(check_cmd, capture_output=True, text=True)
            if "No rules match" not in check_result.stdout:
                logger.info(f"Firewall rule for {malicious_ip} already exists. Skipping duplicate.")
                LEDGER.record(malicious_ip, "skipped_duplicate", detail="firewall rule already exists")
                return jsonify({"status": "skipped", "message": f"Rule for {malicious_ip} already exists"}), 200
            
            command = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}",
                "dir=in",
                "action=block",
                f"remoteip={malicious_ip}"
            ]
        elif current_os == "Linux":
            # sudo only when not already root: in the Docker service
            # (and on a root host) there is no sudo to call.
            prefix = [] if os.geteuid() == 0 else ["sudo"]
            # Prevent duplicate firewall rules on Linux (iptables)
            check_cmd = prefix + ["iptables", "-C", "INPUT", "-s", malicious_ip, "-j", "DROP"]
            check_result = subprocess.run(check_cmd, capture_output=True, text=True)
            if check_result.returncode == 0:
                logger.info(f"Firewall rule for {malicious_ip} already exists. Skipping duplicate.")
                LEDGER.record(malicious_ip, "skipped_duplicate", detail="firewall rule already exists")
                return jsonify({"status": "skipped", "message": f"Rule for {malicious_ip} already exists"}), 200
                
            command = prefix + ["iptables", "-A", "INPUT", "-s", malicious_ip, "-j", "DROP"]
        else:
            logger.error(f"Unsupported OS for automated blocking: {current_os}")
            LEDGER.record(malicious_ip, "error", detail=f"unsupported OS: {current_os}")
            return jsonify({"error": f"Unsupported OS: {current_os}"}), 500
            
        logger.info(f"Executing ({current_os}): {' '.join(command)}")
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        
        logger.info(f"Successfully blocked {malicious_ip}. Output: {result.stdout.strip()}")
        LEDGER.record(malicious_ip, "blocked",
                      vt_score=malicious_score if 'malicious_score' in locals() else None,
                      detail=f"blocked via {current_os} firewall")
        
        # --- PHASE 7: AUTOMATED TEAM ALERTS ---
        discord_url = os.getenv("DISCORD_WEBHOOK_URL")
        slack_url = os.getenv("SLACK_WEBHOOK_URL")
        telegram_token = os.getenv("TELEGRAM_BOT_TOKEN")
        telegram_chat_id = os.getenv("TELEGRAM_CHAT_ID")
        
        vt_text = f" (VirusTotal Score: {malicious_score})" if 'malicious_score' in locals() else ""
        firewall_label = "Windows Firewall" if current_os == "Windows" else "iptables"
        alert_msg = f"🚨 *THREAT BLOCKED* 🚨\n*IP Address:* `{malicious_ip}`\n*Action:* Automatically added to {firewall_label} blocklist.{vt_text}"
        
        try:
            if discord_url:
                requests.post(discord_url, json={"content": alert_msg.replace('*', '**')}, timeout=3)
                logger.info("Alert dispatched to Discord.")
            elif slack_url:
                requests.post(slack_url, json={"text": alert_msg}, timeout=3)
                logger.info("Alert dispatched to Slack.")
            
            if telegram_token and telegram_chat_id:
                tg_url = f"https://api.telegram.org/bot{telegram_token}/sendMessage"
                requests.post(tg_url, json={"chat_id": telegram_chat_id, "text": alert_msg, "parse_mode": "Markdown"}, timeout=3)
                logger.info("Alert dispatched to Telegram.")
        except Exception as e:
            logger.error(f"Failed to dispatch team alert: {e}")
        # ---------------------------------------
        
        return jsonify({"status": "success", "message": f"IP {malicious_ip} blocked via {firewall_label}"}), 200
        
    except subprocess.CalledProcessError as e:
        error_msg = f"stdout: {e.stdout.strip()} | stderr: {e.stderr.strip()}"
        logger.error(f"Failed to execute firewall command. Details: {error_msg}")
        LEDGER.record(malicious_ip, "error", detail=f"firewall command failed: {error_msg}"[:300])
        return jsonify({
            "error": "Failed to update firewall rules", 
            "details": error_msg
        }), 500
    except Exception as e:
        logger.error(f"Unexpected error: {str(e)}")
        LEDGER.record(malicious_ip, "error", detail=f"unexpected error: {str(e)}"[:300])
        return jsonify({"error": "Internal server error"}), 500

@app.route('/incidents', methods=['GET'])
def list_incidents():
    """Recent defense decisions from the incident ledger — the answer
    to "what have we blocked lately?" without grepping log files.
    Same API-key auth as the webhook."""
    provided_key = request.headers.get('x-api-key')
    if not provided_key or not secrets.compare_digest(provided_key.encode(), API_KEY.encode()):
        return jsonify({"error": "Unauthorized"}), 401
    try:
        limit = min(max(int(request.args.get('limit', 50)), 1), 500)
    except ValueError:
        limit = 50
    incidents = LEDGER.recent(limit)
    return jsonify({
        "count": len(incidents),
        "totals": LEDGER.counts(),
        "dedupe_window_hours": DEDUPE_WINDOW_HOURS,
        "incidents": incidents,
    }), 200

if __name__ == '__main__':
    from waitress import serve
    logger.info("Starting Production Active Defense Webhook Listener (Waitress) on port 5001")
    logger.info("Use the WEBHOOK_API_KEY to authenticate.")
    serve(app, host='0.0.0.0', port=5001, threads=8)
