#!/usr/bin/python3 -I
"""WP Security Kit - Telegram relay (run as root).

Modes
  (no args)   deliver alerts queued by the MU-plugins in /var/lib/wp-security-kit/spool/<site-hash>/
  --send      send the text read from stdin (used by the root guard scripts); exit 0 only if delivered
  --check     validate config + Telegram reachability (getMe), send nothing

Why: WordPress runs as each site's own Linux user and must not be able to read the bot token
(/etc/wp-security-kit/config.conf, root 0600). Sites drop alerts into their own spool dir; this relay,
running as root, delivers them. Spool content is attacker-controllable once a site is compromised, so:
- files are opened with O_NOFOLLOW and must be regular, single-link, owned by the spool owner, <= 64 KB
  (blocks symlink/hardlink tricks that would make root read and leak other files);
- every message is tagged with the webroot taken from the root-only index, not from the payload;
- inline buttons are limited to https URL buttons; per-run caps prevent a flood from one site.
A file is deleted only after Telegram accepted it, so a failed delivery is retried on the next run.
"""
import fcntl, json, os, re, stat, sys, time, urllib.parse, urllib.request

CFG = '/etc/wp-security-kit/config.conf'
STATE = '/var/lib/wp-security-kit'
SPOOL = STATE + '/spool'
INDEX = STATE + '/spool-index'
LOCK = '/run/wp-security-kit-relay.lock'
MAX_FILE = 64 * 1024
PER_SITE = 5
PER_RUN = 20


def load_cfg():
    c = {}
    with open(CFG) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            k, v = line.split('=', 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in '"\'':
                v = v[1:-1]
            elif not v.startswith("$'"):
                v = v.replace('\\', '')  # undo bash printf %q escaping of plain values
            c[k.strip()] = v
    if not c.get('PFHD_TG_BOT_TOKEN') or not c.get('PFHD_TG_CHAT_ID'):
        raise SystemExit('missing PFHD_TG_BOT_TOKEN / PFHD_TG_CHAT_ID in ' + CFG)
    return c


def tg(cfg, method, params):
    data = urllib.parse.urlencode(params).encode()
    url = 'https://api.telegram.org/bot%s/%s' % (cfg['PFHD_TG_BOT_TOKEN'], method)
    try:
        with urllib.request.urlopen(url, data, timeout=20) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            return json.load(e)
        except Exception:
            return {'ok': False, 'error_code': e.code}
    except Exception as e:
        return {'ok': False, 'description': str(e)[:200]}


def send(cfg, text, markup=None):
    p = {'chat_id': cfg['PFHD_TG_CHAT_ID'], 'text': text[:4000], 'disable_web_page_preview': 'true'}
    if markup:
        p['reply_markup'] = json.dumps(markup)
    return tg(cfg, 'sendMessage', p)


def safe_markup(m):
    try:
        rows = m.get('inline_keyboard')
        out = []
        for row in rows[:3]:
            r = []
            for b in row[:3]:
                t, u = str(b.get('text', ''))[:64], str(b.get('url', ''))
                if t and u.startswith('https://') and len(u) <= 600 and not re.search(r'\s', u):
                    r.append({'text': t, 'url': u})
            if r:
                out.append(r)
        return {'inline_keyboard': out} if out else None
    except Exception:
        return None


def read_spool_file(path, owner_uid):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != owner_uid or st.st_size > MAX_FILE:
            return None
        return os.read(fd, MAX_FILE + 1).decode('utf-8', 'replace')
    finally:
        os.close(fd)


def log(msg):
    print(time.strftime('%F %T'), msg, flush=True)


def relay(cfg):
    index = {}
    if os.path.exists(INDEX):
        for line in open(INDEX):
            parts = line.rstrip('\n').split(' ', 2)
            if len(parts) == 3:
                index[parts[0]] = (parts[1], parts[2])
    sent_total = 0
    for h in sorted(os.listdir(SPOOL)) if os.path.isdir(SPOOL) else []:
        d = os.path.join(SPOOL, h)
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode):
            continue
        site = index.get(h, (None, '(không rõ webroot %s)' % h[:12]))[1]
        names = sorted(n for n in os.listdir(d) if n.endswith('.json') and not n.startswith('.'))
        # clean stale temp files left by interrupted writers
        for n in os.listdir(d):
            if n.startswith('.') and n.endswith('.tmp'):
                p = os.path.join(d, n)
                try:
                    if time.time() - os.lstat(p).st_mtime > 3600:
                        os.unlink(p)
                except OSError:
                    pass
        backlog = len(names)
        for n in names[:PER_SITE]:
            if sent_total >= PER_RUN:
                return
            p = os.path.join(d, n)
            try:
                raw = read_spool_file(p, st.st_uid)
            except OSError as e:
                # symlink (ELOOP), fifo, vanished...: drop it so planted entries cannot block real alerts
                log('rejected %s: %s' % (p, e))
                try:
                    os.unlink(p)
                except OSError:
                    pass
                continue
            if raw is None:
                log('rejected (not regular/owned/size) %s' % p)
                os.unlink(p); continue
            try:
                obj = json.loads(raw)
                text = str(obj.get('text', ''))[:3700]
                markup = safe_markup(obj.get('reply_markup') or {})
            except Exception:
                text, markup = raw[:3700], None
            if not text.strip():
                os.unlink(p); continue
            text += '\n(webroot: %s)' % site
            if backlog > PER_SITE:
                text += '\n(còn %d cảnh báo chờ gửi của site này)' % (backlog - 1)
            r = send(cfg, text, markup)
            if r.get('ok'):
                os.unlink(p); sent_total += 1; backlog -= 1
                log('sent %s' % p)
                time.sleep(1.1)
            else:
                log('telegram error for %s: %s' % (p, str(r)[:200]))
                return  # stop this run; files stay queued and are retried next minute


def main():
    cfg = load_cfg()
    if '--check' in sys.argv:
        r = tg(cfg, 'getMe', {})
        c = tg(cfg, 'getChat', {'chat_id': cfg['PFHD_TG_CHAT_ID']})
        print('bot ok:', r.get('ok'), '| chat ok:', c.get('ok'), '| chat:', (c.get('result') or {}).get('title'))
        return 0 if r.get('ok') and c.get('ok') else 1
    if '--send' in sys.argv:
        text = sys.stdin.read().strip()
        if not text:
            return 0
        r = send(cfg, text)
        if not r.get('ok'):
            print('telegram error:', str(r)[:200], file=sys.stderr)
        return 0 if r.get('ok') else 1
    # only the spool relay is exclusive; --send must never be skipped (a skipped send would look delivered)
    lockf = open(LOCK, 'w')
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0
    relay(cfg)
    return 0


if __name__ == '__main__':
    sys.exit(main())
