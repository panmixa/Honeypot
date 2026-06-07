#!/bin/bash

# trigger-logs.sh - Test-traffic generator for the honeypot-http dashboard
# Usage: ./trigger-logs.sh [request_count] [delay_ms]

set -e

# Configuration
TARGET_HOST="${HONEYPOT_HOST:-http://127.0.0.1:8080}"
REQUESTS_COUNT="${1:-50}"
DELAY_MS="${2:-100}"

# Output colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Data pools for generating varied requests
USERNAMES=("admin" "root" "user" "guest" "support" "test" "operator" "manager" "superuser" "administrator")
PASSWORDS=("admin" "password" "123456" "qwerty" "letmein" "test123" "admin123" "root123" "pass" "12345678")
SEARCH_QUERIES=("admin" "login" "password" "user" "config" "database" "backup" "select" "union" "health")
API_ENDPOINTS=("/api/v1/auth/login" "/api/v1/users" "/api/v1/config" "/api/v2/admin" "/api/data")
PROBE_PATHS=("/.env" "/wp-login.php" "/wp-admin" "/phpmyadmin" "/admin.php" "/cgi-bin/test.cgi" "/actuator/health" "/.git/config" "/config.php" "/backup.zip")
USER_AGENTS=(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    "curl/7.68.0"
    "python-requests/2.25.1"
    "Nmap Scripting Engine"
    "sqlmap/1.5"
    "Nikto/2.1.6"
    "Metasploit"
    "tester-cli/1.0"
)

# Counters
SUCCESS_COUNT=0
FAIL_COUNT=0

echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Honeypot HTTP - Log Trigger Script                       ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${GREEN}Target:${NC}    $TARGET_HOST"
echo -e "${GREEN}Requests:${NC}  $REQUESTS_COUNT"
echo -e "${GREEN}Delay:${NC}     ${DELAY_MS}ms"
echo ""

# Pick a random element from an array
random_choice() {
    local arr=("$@")
    echo "${arr[$RANDOM % ${#arr[@]}]}"
}

# Send a single request
send_request() {
    local method="$1"
    local path="$2"
    local data="$3"
    local content_type="$4"
    local user_agent="$5"
    
    local response
    local http_code
    
    if [ "$method" = "POST" ]; then
        response=$(curl -s -w "\n%{http_code}" -X POST \
            -H "Content-Type: $content_type" \
            -H "User-Agent: $user_agent" \
            -d "$data" \
            "$TARGET_HOST$path" 2>/dev/null || echo "000")
        http_code=$(echo "$response" | tail -n1)
    else
        response=$(curl -s -w "\n%{http_code}" \
            -H "User-Agent: $user_agent" \
            "$TARGET_HOST$path" 2>/dev/null || echo "000")
        http_code=$(echo "$response" | tail -n1)
    fi
    
    echo "$http_code"
}

# Generate LOGIN_ATTEMPT
trigger_login() {
    local username=$(random_choice "${USERNAMES[@]}")
    local password=$(random_choice "${PASSWORDS[@]}")
    local ua=$(random_choice "${USER_AGENTS[@]}")
    
    local data="username=$username&password=$password"
    local code=$(send_request "POST" "/login" "$data" "application/x-www-form-urlencoded" "$ua")
    
    if [ "$code" != "000" ]; then
        echo -e "${GREEN}✓${NC} LOGIN_ATTEMPT: $username/$password [HTTP $code]"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
        echo -e "${RED}✗${NC} LOGIN_ATTEMPT: Failed"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# Generate SEARCH_QUERY
trigger_search() {
    local query=$(random_choice "${SEARCH_QUERIES[@]}")_$RANDOM
    local ua=$(random_choice "${USER_AGENTS[@]}")
    
    local data="q=$query"
    local code=$(send_request "POST" "/search" "$data" "application/x-www-form-urlencoded" "$ua")
    
    if [ "$code" != "000" ]; then
        echo -e "${GREEN}✓${NC} SEARCH_QUERY: q=$query [HTTP $code]"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
        echo -e "${RED}✗${NC} SEARCH_QUERY: Failed"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# Generate API_PROBE
trigger_api() {
    local username=$(random_choice "${USERNAMES[@]}")
    local password=$(random_choice "${PASSWORDS[@]}")
    local endpoint=$(random_choice "${API_ENDPOINTS[@]}")
    local ua=$(random_choice "${USER_AGENTS[@]}")
    
    local data="{\"username\":\"$username\",\"password\":\"$password\"}"
    local code=$(send_request "POST" "$endpoint" "$data" "application/json" "$ua")
    
    if [ "$code" != "000" ]; then
        echo -e "${GREEN}✓${NC} API_PROBE: $endpoint [HTTP $code]"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
        echo -e "${RED}✗${NC} API_PROBE: Failed"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# Generate ADMIN_PROBE
trigger_admin() {
    local ua=$(random_choice "${USER_AGENTS[@]}")
    local code=$(send_request "GET" "/admin" "" "" "$ua")
    
    if [ "$code" != "000" ]; then
        echo -e "${GREEN}✓${NC} ADMIN_PROBE: /admin [HTTP $code]"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
        echo -e "${RED}✗${NC} ADMIN_PROBE: Failed"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# Generate UPLOAD_ATTEMPT
trigger_upload() {
    local ua=$(random_choice "${USER_AGENTS[@]}")
    local filename="malicious_$RANDOM.php"
    local data="file=$filename&content=<?php phpinfo(); ?>"
    
    local code=$(send_request "POST" "/upload" "$data" "multipart/form-data" "$ua")
    
    if [ "$code" != "000" ]; then
        echo -e "${GREEN}✓${NC} UPLOAD_ATTEMPT: $filename [HTTP $code]"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
        echo -e "${RED}✗${NC} UPLOAD_ATTEMPT: Failed"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# Generate COMMON_PROBE
trigger_probe() {
    local path=$(random_choice "${PROBE_PATHS[@]}")
    local ua=$(random_choice "${USER_AGENTS[@]}")
    
    local code=$(send_request "GET" "$path" "" "" "$ua")
    
    if [ "$code" != "000" ]; then
        echo -e "${GREEN}✓${NC} COMMON_PROBE: $path [HTTP $code]"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
        echo -e "${RED}✗${NC} COMMON_PROBE: Failed"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# Generate SUSPICIOUS_INPUT (SQL-injection attempts)
trigger_suspicious() {
    local ua=$(random_choice "${USER_AGENTS[@]}")
    local injection="admin' OR '1'='1"
    local data="q=$injection"
    
    local code=$(send_request "POST" "/search" "$data" "application/x-www-form-urlencoded" "$ua")
    
    if [ "$code" != "000" ]; then
        echo -e "${YELLOW}✓${NC} SUSPICIOUS_INPUT: SQL injection attempt [HTTP $code]"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
        echo -e "${RED}✗${NC} SUSPICIOUS_INPUT: Failed"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# Generate ROBOTS_ACCESS
trigger_robots() {
    local ua=$(random_choice "${USER_AGENTS[@]}")
    local code=$(send_request "GET" "/robots.txt" "" "" "$ua")
    
    if [ "$code" != "000" ]; then
        echo -e "${GREEN}✓${NC} ROBOTS_ACCESS: /robots.txt [HTTP $code]"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
        echo -e "${RED}✗${NC} ROBOTS_ACCESS: Failed"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

# Functions array (random pick)
ACTIONS=(
    "trigger_login"
    "trigger_search"
    "trigger_api"
    "trigger_admin"
    "trigger_upload"
    "trigger_probe"
    "trigger_suspicious"
    "trigger_robots"
)

# ============================================================
# ATTACK SCENARIOS (for the correlation layer to detect)
# ============================================================

# Scenario 1: RECON_CRAWL - mass path scanning
scenario_recon_crawl() {
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BLUE}🎯 SCENARIO 1: Recon Crawl (mass path scan)${NC}"
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${YELLOW}Requires: 25+ unique paths OR 20+ not_found/common_probe in 60s${NC}"
    echo ""
    
    local ua="Nikto/2.1.6"
    local paths=(
        "/.env" "/wp-login.php" "/wp-admin" "/phpmyadmin" "/pma" 
        "/admin.php" "/cgi-bin/test.cgi" "/actuator/health" "/.git/config" 
        "/config.php" "/backup.zip" "/backup.sql" "/.htaccess" "/web.config"
        "/phpinfo.php" "/info.php" "/test.php" "/shell.php" "/upload.php"
        "/admin" "/administrator" "/wp-content" "/wp-includes" "/xmlrpc.php"
        "/readme.html" "/.env.backup" "/database.sql" "/db_backup.sql"
        "/config.yml" "/settings.php" "/configuration.php"
    )
    
    for path in "${paths[@]}"; do
        local code=$(send_request "GET" "$path" "" "" "$ua")
        if [ "$code" != "000" ]; then
            echo -e "${GREEN}✓${NC} PROBE: $path [HTTP $code]"
            SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
        else
            FAIL_COUNT=$((FAIL_COUNT + 1))
        fi
        sleep 0.05  # 50ms between requests for a fast scan
    done
    
    echo ""
    echo -e "${GREEN}✅ Scenario 1 finished: ${#paths[@]} paths scanned${NC}"
    echo -e "${YELLOW}⏳ Waiting for scenario detection...${NC}"
    sleep 2
    echo ""
}

# Scenario 2: ADMIN_LOGIN_SEQUENCE - admin probe + brute-force
scenario_admin_login_sequence() {
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BLUE}🎯 SCENARIO 2: Admin Login Sequence (admin probe + brute-force)${NC}"
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${YELLOW}Requires: access to /admin → 1+ login attempts within 5 minutes${NC}"
    echo ""
    
    local ua="Metasploit"
    
    # Step 1: Admin-panel discovery
    echo -e "${YELLOW}[1/2] Probing the admin panel...${NC}"
    local code=$(send_request "GET" "/admin" "" "" "$ua")
    if [ "$code" != "000" ]; then
        echo -e "${GREEN}✓${NC} ADMIN_PROBE: /admin [HTTP $code]"
        SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
    sleep 0.5
    
    # Step 2: Credential brute-force
    echo -e "${YELLOW}[2/2] Brute-forcing credentials...${NC}"
    local credentials=(
        "admin:admin"
        "admin:password"
        "admin:123456"
        "root:root"
        "administrator:admin"
    )
    
    for cred in "${credentials[@]}"; do
        IFS=':' read -r user pass <<< "$cred"
        local data="username=$user&password=$pass"
        local code=$(send_request "POST" "/login" "$data" "application/x-www-form-urlencoded" "$ua")
        if [ "$code" != "000" ]; then
            echo -e "${GREEN}✓${NC} LOGIN_ATTEMPT: $user/$pass [HTTP $code]"
            SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
        else
            FAIL_COUNT=$((FAIL_COUNT + 1))
        fi
        sleep 0.2
    done
    
    echo ""
    echo -e "${GREEN}✅ Scenario 2 finished: 1 admin probe + ${#credentials[@]} login attempts${NC}"
    echo -e "${YELLOW}⏳ Waiting for scenario detection...${NC}"
    sleep 2
    echo ""
}

# Scenario 3: API_BURST - mass API requests
scenario_api_burst() {
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BLUE}🎯 SCENARIO 3: API Burst (mass API requests)${NC}"
    echo -e "${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${YELLOW}Requires: 25+ API requests within 2 minutes${NC}"
    echo ""
    
    local ua="python-requests/2.25.1"
    local api_endpoints=(
        "/api/v1/auth/login"
        "/api/v1/users"
        "/api/v1/config"
        "/api/v2/admin"
        "/api/data"
    )
    
    local total_requests=30
    echo -e "${YELLOW}Sending $total_requests API requests...${NC}"
    
    for i in $(seq 1 $total_requests); do
        local endpoint=$(random_choice "${api_endpoints[@]}")
        local username=$(random_choice "${USERNAMES[@]}")
        local password=$(random_choice "${PASSWORDS[@]}")
        local data="{\"username\":\"$username\",\"password\":\"$password\",\"attempt\":$i}"
        
        local code=$(send_request "POST" "$endpoint" "$data" "application/json" "$ua")
        if [ "$code" != "000" ]; then
            echo -e "${GREEN}✓${NC} API_PROBE [$i/$total_requests]: $endpoint [HTTP $code]"
            SUCCESS_COUNT=$((SUCCESS_COUNT + 1))
        else
            FAIL_COUNT=$((FAIL_COUNT + 1))
        fi
        sleep 0.1  # 100ms between requests
    done
    
    echo ""
    echo -e "${GREEN}✅ Scenario 3 finished: $total_requests API requests${NC}"
    echo -e "${YELLOW}⏳ Waiting for scenario detection...${NC}"
    sleep 2
    echo ""
}

# Check that the honeypot is reachable
echo -e "${YELLOW}Checking honeypot availability...${NC}"
if ! curl -s --max-time 5 "$TARGET_HOST/health" > /dev/null 2>&1; then
    echo -e "${RED}✗ Error: Honeypot is not accessible at $TARGET_HOST${NC}"
    echo -e "${YELLOW}  Make sure the honeypot server is running:${NC}"
    echo -e "${YELLOW}  node server.js${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Honeypot is online${NC}"
echo ""

# Pick the run mode
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Choose mode:                                              ║${NC}"
echo -e "${BLUE}╠════════════════════════════════════════════════════════════╣${NC}"
echo -e "${BLUE}║  1) Random requests (default)                              ║${NC}"
echo -e "${BLUE}║  2) Scenario 1: Recon Crawl                                ║${NC}"
echo -e "${BLUE}║  3) Scenario 2: Admin Login Sequence                       ║${NC}"
echo -e "${BLUE}║  4) Scenario 3: API Burst                                  ║${NC}"
echo -e "${BLUE}║  5) All 3 scenarios in sequence                            ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Check whether mode was passed as the 3rd argument
MODE="${3:-1}"

case $MODE in
    2)
        scenario_recon_crawl
        ;;
    3)
        scenario_admin_login_sequence
        ;;
    4)
        scenario_api_burst
        ;;
    5)
        echo -e "${BLUE}🚀 Running all 3 scenarios...${NC}"
        echo ""
        scenario_recon_crawl
        scenario_admin_login_sequence
        scenario_api_burst
        ;;
    1|*)
        # Generate random requests
        echo -e "${BLUE}Starting random log generation...${NC}"
        echo ""

        for i in $(seq 1 $REQUESTS_COUNT); do
            # Pick a random action
            action=$(random_choice "${ACTIONS[@]}")
            
            # Execute the action
            $action
            
            # Delay between requests
            sleep $(echo "scale=3; $DELAY_MS/1000" | bc)
        done
        ;;
esac

echo ""
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║  Summary                                                   ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo -e "${GREEN}Successful:${NC} $SUCCESS_COUNT"
echo -e "${RED}Failed:${NC}     $FAIL_COUNT"
echo -e "${BLUE}Total:${NC}      $REQUESTS_COUNT"
echo ""
echo -e "${YELLOW}Check dashboard at:${NC} http://localhost:8090"
echo -e "${YELLOW}Logs location:${NC}      ./logs/events.jsonl"
echo ""
