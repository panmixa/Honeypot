// Centralized event types for the honeypot system.
// Stage 3: added derived/correlation types (scenario + session summary).
// Stage 6: added multi-protocol types (FTP / Telnet / SSH-via-Cowrie).
// Keep this list stable; it is referenced by reports and the thesis writeup.
module.exports = Object.freeze({
  // ----- HTTP layer -----
  GENERIC_REQUEST: "generic_request",

  // Interaction with decoy features
  LOGIN_ATTEMPT: "login_attempt",
  SEARCH_QUERY: "search_query",
  ADMIN_PROBE: "admin_probe",
  UPLOAD_ATTEMPT: "upload_attempt",
  API_PROBE: "api_probe",
  ROBOTS_ACCESS: "robots_access",

  // Recon / probing for common sensitive resources
  COMMON_PROBE: "common_probe",
  NOT_FOUND: "not_found",

  // Heuristic classification (safe, non-exploit)
  SUSPICIOUS_INPUT: "suspicious_input",

  // ----- FTP layer (Stage 6) -----
  FTP_CONNECT: "ftp_connect",
  FTP_LOGIN_ATTEMPT: "ftp_login_attempt",
  FTP_LOGIN_SUCCESS: "ftp_login_success",
  FTP_COMMAND: "ftp_command",
  FTP_LIST: "ftp_list",
  FTP_RETR: "ftp_retr",
  FTP_STOR: "ftp_stor",
  FTP_DISCONNECT: "ftp_disconnect",

  // ----- Telnet layer (Stage 6) -----
  TELNET_CONNECT: "telnet_connect",
  TELNET_LOGIN_ATTEMPT: "telnet_login_attempt",
  TELNET_LOGIN_SUCCESS: "telnet_login_success",
  TELNET_COMMAND: "telnet_command",
  TELNET_DISCONNECT: "telnet_disconnect",

  // ----- SSH layer via Cowrie adapter (Stage 6) -----
  SSH_CONNECT: "ssh_connect",
  SSH_LOGIN_ATTEMPT: "ssh_login_attempt",
  SSH_LOGIN_SUCCESS: "ssh_login_success",
  SSH_COMMAND: "ssh_command",
  SSH_FILE_DOWNLOAD: "ssh_file_download",
  SSH_DISCONNECT: "ssh_disconnect",

  // ----- Derived events (correlation layer) -----
  SCENARIO_DETECTED: "scenario_detected",
  SESSION_SUMMARY: "session_summary",
  CROSS_PROTOCOL_SCENARIO: "cross_protocol_scenario",
});
