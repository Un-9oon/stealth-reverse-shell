#!/bin/bash
set -e

R='\033[0;31m'; G='\033[0;32m'; C='\033[0;36m'; Y='\033[1;33m'; N='\033[0m'

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"

echo -e "${C}════════════════════════════════════════════════════════${N}"
echo -e "${G}  CDN Relay Setup (Cloudflare Workers)${N}"
echo -e "${C}════════════════════════════════════════════════════════${N}"
echo ""

# ── Step 1: Install wrangler from the lockfile ──
if [ ! -d node_modules ]; then
    echo -e "${C}[*]${N} Installing dependencies (npm ci)..."
    npm ci
fi

# ── Step 2: Auth check ──
echo -e "${C}[*]${N} Checking Cloudflare auth..."
if ! npx wrangler whoami &>/dev/null 2>&1; then
    echo -e "${Y}[!]${N} Not logged in. Run: npx wrangler login"
    exit 1
fi

# ── Step 3: Generate the shared token and deploy ──
AUTH_TOKEN=$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 20)

echo -e "${C}[*]${N} Deploying worker..."
DEPLOY_OUTPUT=$(npx wrangler deploy 2>&1) || { echo "$DEPLOY_OUTPUT"; exit 1; }
echo "$DEPLOY_OUTPUT"

WORKER_URL=$(echo "$DEPLOY_OUTPUT" | grep -oE 'https://[A-Za-z0-9._-]+\.workers\.dev' | head -1)
if [ -z "$WORKER_URL" ]; then
    echo -e "${R}[-]${N} Could not detect the worker URL."
    echo -e "${Y}[!]${N} Set it manually in relay/.env as ERS_RELAY_URL."
    WORKER_URL="https://YOUR-WORKER.workers.dev"
fi
RELAY_DOMAIN=${WORKER_URL#https://}

# ── Step 4: Store the token as a Worker secret, never in source ──
echo -e "${C}[*]${N} Storing RELAY_TOKEN as a Worker secret..."
if ! printf '%s' "$AUTH_TOKEN" | npx wrangler secret put RELAY_TOKEN >/dev/null 2>&1; then
    echo -e "${R}[-]${N} Could not store the secret automatically."
    echo -e "${Y}[!]${N} Run manually: npx wrangler secret put RELAY_TOKEN"
    echo -e "${Y}[!]${N} Then put the same token in relay/.env."
fi

# ── Step 5: Write local listener configuration (git-ignored, 0600) ──
cat > .env <<EOF
ERS_RELAY_URL=wss://${RELAY_DOMAIN}/?r=l
ERS_RELAY_TOKEN=${AUTH_TOKEN}
EOF
chmod 600 .env

echo ""
echo -e "${C}════════════════════════════════════════════════════════${N}"
echo -e "${G}  DEPLOYED${N}"
echo -e "${C}════════════════════════════════════════════════════════${N}"
echo ""
echo -e "  Worker: ${G}${RELAY_DOMAIN}${N}"
echo -e "  Config: ${G}relay/.env${N} (mode 0600, git-ignored)"
echo ""
echo -e "  ${Y}Next steps:${N}"
echo ""
echo -e "  1. Build the implant in relay mode:"
echo -e "     ${G}bash deploy.sh --windows --relay ${RELAY_DOMAIN}${N}"
echo ""
echo -e "  2. Start the listener (it reads relay/.env automatically):"
echo -e "     ${G}python3 relay/listener_relay.py${N}"
echo ""
echo -e "  ${C}Traffic flow:${N}"
echo -e "  Implant → HTTPS → Cloudflare CDN → Worker → WSS → Listener"
echo -e "  (real CF IP, real CF cert, real CF ASN)"
echo ""
