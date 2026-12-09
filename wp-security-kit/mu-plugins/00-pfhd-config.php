<?php
/**
 * Plugin Name: WP Security Kit Config
 * Description: Telegram config loader + alert spool. Version 2.0.0
 *
 * Telegram credentials live in /etc/wp-security-kit/config.conf (root:root 0600). WordPress normally
 * runs as the site's own Linux user (suEXEC / runuser), which cannot - and must not - read that file.
 * In that case alerts are written to a per-site spool directory and delivered by the root-only relay
 * (wpsk-tg-relay.py). The bot token therefore never becomes readable by site code or a webshell.
 */
if (!defined('ABSPATH')) exit;

$cfg = '/etc/wp-security-kit/config.conf';
$values = array();
if (@is_readable($cfg)) {
    $parsed = @parse_ini_file($cfg, false, INI_SCANNER_RAW);
    if (is_array($parsed)) $values = $parsed;
}
if (!defined('PFHD_TG_BOT_TOKEN')) define('PFHD_TG_BOT_TOKEN', (string)($values['PFHD_TG_BOT_TOKEN'] ?? ''));
if (!defined('PFHD_TG_CHAT_ID')) define('PFHD_TG_CHAT_ID', (string)($values['PFHD_TG_CHAT_ID'] ?? ''));
if (!defined('WPSK_APPROVAL_SECRET')) define('WPSK_APPROVAL_SECRET', (string)($values['WPSK_APPROVAL_SECRET'] ?? ''));
unset($cfg, $values, $parsed);

if (!function_exists('wpsk_spool_dir')) {
    /** Per-site spool created by install.sh: /var/lib/wp-security-kit/spool/<sha256(realpath(webroot))>. */
    function wpsk_spool_dir() {
        if (defined('WPSK_SPOOL_DIR')) return rtrim((string)WPSK_SPOOL_DIR, '/');
        $root = realpath(ABSPATH);
        if ($root === false) $root = rtrim(ABSPATH, '/');
        return '/var/lib/wp-security-kit/spool/' . hash('sha256', rtrim($root, '/'));
    }
}

if (!function_exists('wpsk_spool_alert')) {
    /** Queue one alert for the root relay. Atomic (tmp + rename). Returns true when queued. */
    function wpsk_spool_alert($text, $reply_markup = null) {
        $dir = wpsk_spool_dir();
        if (!@is_dir($dir) || !@is_writable($dir)) {
            error_log('[WP Security Kit] Telegram config unreadable and spool not writable: ' . $dir);
            return false;
        }
        $payload = array('time' => time(), 'text' => (string)$text);
        if ($reply_markup) $payload['reply_markup'] = $reply_markup;
        $json = function_exists('wp_json_encode') ? wp_json_encode($payload) : json_encode($payload);
        if (!is_string($json) || strlen($json) > 60000) $json = json_encode(array('time' => time(), 'text' => substr((string)$text, 0, 3800)));
        $name = sprintf('%d-%s', time(), bin2hex(random_bytes(6)));
        $tmp = $dir . '/.' . $name . '.tmp';
        if (@file_put_contents($tmp, $json, LOCK_EX) === false) {
            error_log('[WP Security Kit] cannot write spool file in ' . $dir);
            return false;
        }
        @chmod($tmp, 0600);
        if (!@rename($tmp, $dir . '/' . $name . '.json')) {
            @unlink($tmp);
            error_log('[WP Security Kit] cannot publish spool file in ' . $dir);
            return false;
        }
        return true;
    }
}

if (!function_exists('pfhd_tg_alert')) {
    /**
     * Send an alert. Direct to Telegram when this process can read the config (root CLI), otherwise -
     * or when the direct send fails - queue it for the root relay. Returns true only when the alert was
     * delivered or durably queued, so callers can avoid marking an event "reported" when it was lost.
     */
    function pfhd_tg_alert($message, $options = array()) {
        $text = "[WP SECURITY] " . wp_strip_all_tags((string)$message);
        $markup = !empty($options['reply_markup']) ? $options['reply_markup'] : null;
        if (PFHD_TG_BOT_TOKEN && PFHD_TG_CHAT_ID) {
            $body = array('chat_id' => PFHD_TG_CHAT_ID, 'text' => $text, 'disable_web_page_preview' => 'true');
            if ($markup) $body['reply_markup'] = wp_json_encode($markup);
            $response = wp_remote_post('https://api.telegram.org/bot' . rawurlencode(PFHD_TG_BOT_TOKEN) . '/sendMessage', array(
                'timeout' => 5,
                'body' => $body,
            ));
            if (!is_wp_error($response) && 200 === (int)wp_remote_retrieve_response_code($response)) return true;
        }
        return wpsk_spool_alert($text, $markup);
    }
}
