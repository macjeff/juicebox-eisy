"""JuiceBox 40 local node: UDP status listener, charge-limit replies, telnet redirect keeper, charge results.

The JuiceBox protocol knowledge comes from JuicePassProxy (Apache 2.0, Juice Rescue,
github.com/JuiceRescue/juicepassproxy) and juicebox-protocol (MIT, Philip Kocanda).
See README.md and LICENSE.md.
"""
import datetime
import json
import os
import re
import socket
import threading
import time

import udi_interface

LOGGER = udi_interface.LOGGER

CLOUD_HOST = 'ohm.voltie.us'
CLOUD_PORT = 8042
OFFLINE_AFTER_S = 120

# ---------------------------------------------------------------- protocol
STATUS_UNPLUGGED = 0
STATUS_PLUGGED_IN = 1
STATUS_CHARGING = 2
STATUS_ERROR = 5
STATUS_UNKNOWN = 99

_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_BASE = re.compile(r'^(?P<serial>[0-9]+):(?P<version>v[0-9]+[eu]?)')
_BASE_NO_VERSION = re.compile(r'^(?P<serial>[0-9]+):(?P<data>.*)')
_PAYLOAD_CRC = re.compile(r'(?P<payload>[^!]*)(!(?P<crc>[A-Z0-9]{3}))?(?:\$|:)')
_PART = re.compile(r'((?P<serial>[0-9]+):)?[,]?(?P<type>[A-Za-z]+)(?P<value>[-]?[0-9]+[u]?)')


def crc_int(data):
    h = 0
    for ch in data:
        h ^= (h << 5) + (h >> 2) + ord(ch)
        h &= 0xFFFF
    return h


def crc_base35(data):
    number = crc_int(data)
    out = ""
    while number > 1 or len(out) < 3:
        number, i = divmod(number, 35)
        if i == 24:
            i = 35
        out += _ALPHABET[i]
    return out


def _num(values, key):
    v = values.get(key)
    if v is None:
        return None
    try:
        return float(v.rstrip('u'))
    except ValueError:
        return None


def decode_status(values, version):
    """Turn the raw letter->text values of a status message into numbers."""
    s = _num(values, 'S')
    a = _num(values, 'A')
    if s is not None and int(s) in (0, 1, 2, 5):
        state = int(s)
    elif s is None and a is not None:
        state = STATUS_CHARGING if a > 0 else STATUS_PLUGGED_IN
    else:
        state = STATUS_UNKNOWN
    amps = 0.0 if a is None else round(a * 0.1, 1)
    vraw = values.get('V')
    volts = None if vraw is None else (float(vraw) if len(vraw) < 4 else round(float(vraw) * 0.1, 1))
    e = _num(values, 'E')
    lt = _num(values, 'L')
    t = _num(values, 'T')
    f = _num(values, 'f')
    m = _num(values, 'm')
    up = _num(values, 'u')
    lim_on = _num(values, 'M')
    lim_off = _num(values, 'C')
    return {
        'state': state,
        'code': None if s is None else int(s),
        'amps': amps,
        'volts': volts,
        'watts': None if volts is None else round(volts * amps),
        'session_kwh': None if e is None else round(e / 1000.0, 2),
        'lifetime_kwh': None if lt is None else round(lt / 1000.0, 1),
        'temp_f': None if t is None else round(t * 1.8 + 32, 1),
        'frequency': None if f is None else round(f * 0.01, 2),
        'rated': None if m is None else int(m),
        'uptime': None if up is None else int(up),
        'lim_on': None if lim_on is None else int(lim_on),
        'lim_off': None if lim_off is None else int(lim_off),
        'new_protocol': version == 'v09u',
        'version': version,
    }


def _split_payload(payload):
    values = {}
    tmp = payload
    while tmp:
        m = _PART.search(tmp)
        if not m or m.start() != 0:
            break
        key = m.group('type')
        if key not in values:
            values[key] = m.group('value')
        tmp = tmp[len(m.group(0)):]
    return values


def parse(data):
    """Return ('status', dict), ('debug', text) or ('encrypted', version). Raise ValueError if unusable."""
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        head = data[:33].decode('ascii', errors='ignore')
        m = _BASE.search(head)
        if m:
            return ('encrypted', m.group('version'))
        raise ValueError('undecodable message')
    m = _BASE.search(text)
    if m:
        version = m.group('version')
        if version in ('v09e', 'v08'):
            return ('encrypted', version)
        pm = _PAYLOAD_CRC.search(text)
        if not pm:
            raise ValueError('bad format: %r' % text)
        payload, crc = pm.group('payload'), pm.group('crc')
        if crc and crc != crc_base35(payload):
            raise ValueError('CRC mismatch: %r' % text)
        body = payload[m.end():].lstrip(',')
        return ('status', decode_status(_split_payload(body), version))
    m = _BASE_NO_VERSION.search(text)
    if m:
        data_part = m.group('data')
        if data_part.startswith('DBG'):
            return ('debug', data_part[4:].rstrip(':'))
        pm = _PAYLOAD_CRC.search(text)
        payload = pm.group('payload') if pm else text
        body = payload[len(m.group('serial')) + 1:]
        return ('status', decode_status(_split_payload(body), ''))
    raise ValueError('unknown message: %r' % text)


def build_command(online_amps, offline_amps, counter, new_protocol, command=6, when=None):
    """Build the reply that sets the JuiceBox charge limits."""
    when = when or datetime.datetime.now()
    payload = "CMD%s%s" % (when.strftime('%w'), when.strftime('%H%M'))
    if new_protocol:
        payload += "A%04dM%03d" % (online_amps, offline_amps)
    else:
        payload += "A%02dM%02d" % (online_amps, offline_amps)
    payload += "C%03dS%03d" % (command, counter)
    return "%s!%s$" % (payload, crc_base35(payload))


# ---------------------------------------------------------------- telnet
_UDPC_LINE = re.compile(r'#\s*(\d+)\s+UDPC\s+(\S+)')


def tel_close(sock):
    if sock:
        try:
            sock.close()
        except OSError:
            pass


def tel_read_until(sock, marker, timeout):
    buf = b''
    deadline = time.time() + timeout
    while marker not in buf:
        if time.time() > deadline:
            raise RuntimeError('timeout waiting for %r; got %r' % (marker, buf))
        try:
            chunk = sock.recv(1024)
        except socket.timeout:
            raise RuntimeError('timeout waiting for %r; got %r' % (marker, buf))
        if not chunk:
            raise RuntimeError('connection closed; got %r' % buf)
        buf += re.sub(rb'\xff[\xfb-\xfe].', b'', chunk)
    return buf


def tel_open(host, port, timeout=10.0):
    """Open the JuiceBox Gecko OS console (port 2000). The console needs about 2 s before it takes commands."""
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout)
        sock.settimeout(timeout)
        time.sleep(2)
        sock.sendall(b'\r\n')
        tel_read_until(sock, b'>', timeout)
        return sock
    except Exception:
        tel_close(sock)
        raise


def tel_cmd(sock, cmd, timeout=10.0):
    sock.sendall(cmd.encode('ascii') + b'\r\n')
    out = tel_read_until(sock, b'> ', timeout)
    return out.decode('ascii', errors='ignore')


def tel_streams(sock):
    out = tel_cmd(sock, 'list')
    return [(int(m.group(1)), m.group(2)) for m in _UDPC_LINE.finditer(out)]


def tel_point(sock, host, port):
    """Close every UDPC stream and open one to host:port. Never saved to flash."""
    for sid, _dest in tel_streams(sock):
        tel_cmd(sock, 'stream_close %d' % sid)
    tel_cmd(sock, 'udpc %s %d' % (host, port))


# ---------------------------------------------------------------- node
def _int(value, default, lo=None, hi=None):
    try:
        n = int(float(str(value).strip()))
    except Exception:
        return default
    if lo is not None and n < lo:
        return default
    if hi is not None and n > hi:
        return default
    return n


def _is_ip(value):
    return bool(re.match(r'^\d{1,3}(\.\d{1,3}){3}$', str(value or '').strip()))


class VehicleNode(udi_interface.Node):
    """The car: plugged in, charging, and how the last charge ended."""
    id = 'vehicle'
    drivers = [
        {'driver': 'ST', 'value': 0, 'uom': 25, 'name': 'Status'},
        {'driver': 'PLUGGED', 'value': 0, 'uom': 2, 'name': 'Plugged In'},
        {'driver': 'CHARGING', 'value': 0, 'uom': 2, 'name': 'Charging Now'},
        {'driver': 'RESULT', 'value': 0, 'uom': 25, 'name': 'Charge Result'},
        {'driver': 'LAST_KWH', 'value': 0, 'uom': 33, 'name': 'Last Charge Energy'},
        {'driver': 'LAST_MIN', 'value': 0, 'uom': 45, 'name': 'Last Charge Minutes'},
        {'driver': 'END_AMPS', 'value': 0, 'uom': 1, 'name': 'Current At End'},
        {'driver': 'REF_KWH', 'value': 0, 'uom': 33, 'name': 'Full Charge Reference'},
        {'driver': 'PCT_REF', 'value': 0, 'uom': 51, 'name': 'Last Charge Vs Reference'},
        {'driver': 'CHG12', 'value': 0, 'uom': 2, 'name': 'Charged In Last 12 Hours'},
        {'driver': 'PLUG_MIN', 'value': 0, 'uom': 45, 'name': 'Minutes Since Plugged In'},
        {'driver': 'END_MIN', 'value': 0, 'uom': 45, 'name': 'Minutes Since Charge Ended'},
        {'driver': 'LAST_START', 'value': 0, 'uom': 56, 'name': 'Last Charge Started (HHMM)'},
        {'driver': 'LAST_END', 'value': 0, 'uom': 56, 'name': 'Last Charge Ended (HHMM)'},
    ]

    def __init__(self, polyglot, primary, address, name, owner):
        super().__init__(polyglot, primary, address, name)
        self.poly = polyglot
        self.owner = owner

    def markfull(self, command=None, *args):
        self.owner.mark_full()

    def query(self, command=None):
        self.reportDrivers()

    commands = {'MARKFULL': markfull}


class JuiceBoxNode(udi_interface.Node):
    id = 'juicebox'
    drivers = [
        {'driver': 'ST', 'value': 0, 'uom': 25, 'name': 'Charge State'},
        {'driver': 'ONLINE', 'value': 0, 'uom': 2, 'name': 'Charger Online'},
        {'driver': 'ALLOWED', 'value': 1, 'uom': 2, 'name': 'Charging Allowed'},
        {'driver': 'PLUGGED_IN', 'value': 0, 'uom': 2, 'name': 'Car Plugged In'},
        {'driver': 'CHARGING', 'value': 0, 'uom': 2, 'name': 'Charging Now'},
        {'driver': 'FAULT', 'value': 0, 'uom': 2, 'name': 'Charger Error'},
        {'driver': 'STATUS_CODE', 'value': 0, 'uom': 56, 'name': 'Status Code'},
        {'driver': 'POWER_EVENT', 'value': 0, 'uom': 2, 'name': 'Power Event'},
        {'driver': 'LOW_VOLT', 'value': 0, 'uom': 2, 'name': 'Low Voltage'},
        {'driver': 'MIN_VOLT', 'value': 0, 'uom': 72, 'name': 'Lowest Voltage Today'},
        {'driver': 'RESTARTS', 'value': 0, 'uom': 56, 'name': 'Restarts Today'},
        {'driver': 'CC', 'value': 0, 'uom': 1, 'name': 'Charging Current'},
        {'driver': 'CV', 'value': 0, 'uom': 72, 'name': 'Line Voltage'},
        {'driver': 'CPW', 'value': 0, 'uom': 73, 'name': 'Charging Power'},
        {'driver': 'SESSION_KWH', 'value': 0, 'uom': 33, 'name': 'Session Energy'},
        {'driver': 'TPW', 'value': 0, 'uom': 33, 'name': 'Lifetime Energy'},
        {'driver': 'CLITEMP', 'value': 0, 'uom': 17, 'name': 'Charger Temperature'},
        {'driver': 'FREQ', 'value': 0, 'uom': 90, 'name': 'Line Frequency'},
        {'driver': 'LIMIT_ON', 'value': 0, 'uom': 1, 'name': 'Online Limit'},
        {'driver': 'LIMIT_OFF', 'value': 0, 'uom': 1, 'name': 'Offline Limit'},
        {'driver': 'RATED_AMPS', 'value': 0, 'uom': 1, 'name': 'Rated Current'},
        {'driver': 'CHG_ON', 'value': 0, 'uom': 1, 'name': 'Charger Online Limit'},
        {'driver': 'CHG_OFF', 'value': 0, 'uom': 1, 'name': 'Charger Offline Limit'},
        {'driver': 'REDIRECT', 'value': 0, 'uom': 25, 'name': 'Data Stream Target'},
        {'driver': 'LINK', 'value': 0, 'uom': 25, 'name': 'Charger Link'},
        {'driver': 'RECONN', 'value': 0, 'uom': 56, 'name': 'Auto Reconnects'},
    ]

    def __init__(self, polyglot, primary, address, name):
        super().__init__(polyglot, primary, address, name)
        self.poly = polyglot
        self._stop = threading.Event()
        self._params = {}
        self._limit = 16            # amps sent to the charger while online
        self._offline_limit = 16    # amps the charger uses if it loses the eisy
        self._stopped = False       # True after Stop Charging; saved so a restart keeps it
        self._stop_offline = True   # while stopped, also send 0 A as the offline limit
        self._param_limit = None
        self._state_loaded = False
        self._state_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'persist', 'juicebox_state.json')
        self._low_volts = 210.0     # below this line voltage = brown-out
        self._event_minutes = 10    # how long Power Event stays on
        self._event_until = 0.0
        self._low_active = False
        self._restarts = 0
        self._min_volt = None
        self._day = time.strftime('%Y%m%d')
        self._keep_redirect = True
        self._counter = 0
        self._last_rx = 0.0
        self._online = None
        self._encrypted_warned = False
        self._tel_lock = threading.Lock()
        self._sock = None
        self._started = False
        self._begin_time = time.time()
        self._link = 0              # 0 ok, 1 reconnecting, 2 console unreachable, 3 console ok but no data
        self._last_try = 0.0
        self._tries = 0
        self._reconn = 0
        self._recovering = False
        self._tel = None            # one console session, kept open (closing it ends our data stream)
        self._last_u = None
        self._vehicle = None
        self._vehicle_type = 'Volt'
        self._prev_state = None
        self._sess = None           # charging session in progress
        self._end_since = None      # when charging stopped (debounce before calling it finished)
        self._stop_ts = 0.0         # when Stop Charging was last used
        self._last = {}             # last finished session
        self._ref = {}              # reference full charge (Mark Last Charge As Full)
        self._last_charge_ts = 0.0
        self._chg12 = None
        self._plugged_since = None  # when the car was plugged in (None = unplugged / not known)
        self._last_end_ts = 0.0     # when the last charge ended
        self._log_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'persist', 'charge_log.jsonl')
        self._mins = {}

    # ---- settings
    def apply_params(self, params):
        p = dict(params or {})
        self._params = p
        self._jb_ip = str(p.get('juicebox_ip', '')).strip()
        self._eisy_ip = str(p.get('eisy_ip', '')).strip()
        self._udp_port = _int(p.get('udp_port'), 8047, 1025, 65535)
        self._tel_port = _int(p.get('telnet_port'), 2000, 1, 65535)
        self._auto_redirect = str(p.get('auto_redirect', 'yes')).strip().lower() not in ('no', 'false', '0', 'off')
        self._offline_limit = _int(p.get('offline_limit'), 16, 6, 40)
        self._vehicle_type = str(p.get('vehicle_type') or 'Volt').strip() or 'Volt'
        v = self._vehicle
        if v is not None and getattr(v, 'name', None) != self._vehicle_type:
            try:
                v.rename(self._vehicle_type)
            except Exception as ex:
                LOGGER.warning('JuiceBox: could not rename the vehicle node: %s', ex)
        self._stop_offline = str(p.get('stop_blocks_offline', 'yes')).strip().lower() not in ('no', 'false', '0', 'off')
        self._low_volts = float(_int(p.get('low_voltage'), 210, 100, 239))
        self._event_minutes = _int(p.get('event_minutes'), 10, 1, 1440)
        param_limit = _int(p.get('online_limit'), 16, 6, 40)
        if not self._state_loaded:
            self._state_loaded = True
            saved = self._load_state()
            self._stopped = bool(saved.get('stopped', False))
            if saved.get('day') == self._day:
                self._restarts = _int(saved.get('restarts'), 0, 0, 100000)
                mv = saved.get('min_volt')
                self._min_volt = float(mv) if isinstance(mv, (int, float)) else None
            self._limit = _int(saved.get('limit'), param_limit, 6, 40)
            self._param_limit = param_limit
            self._last = saved.get('last') if isinstance(saved.get('last'), dict) else {}
            self._ref = saved.get('ref') if isinstance(saved.get('ref'), dict) else {}
            lc = saved.get('last_charge_ts')
            self._last_charge_ts = float(lc) if isinstance(lc, (int, float)) else 0.0
            ps = saved.get('plugged_since')
            self._plugged_since = float(ps) if isinstance(ps, (int, float)) else None
            le = saved.get('last_end_ts')
            self._last_end_ts = float(le) if isinstance(le, (int, float)) else 0.0
            sv = saved.get('sess')
            if isinstance(sv, dict) and isinstance(sv.get('start'), (int, float)) and time.time() - sv['start'] < 86400:
                self._sess = {'start': float(sv['start']), 'kwh': float(sv.get('kwh', 0.0)), 'amps': list(sv.get('amps', []))[-6:]}
                self._prev_state = 2
            self._report_vehicle()
        elif param_limit != self._param_limit:
            self._param_limit = param_limit
            self._limit = param_limit
            self._save_state()
        problems = []
        if self._auto_redirect and not _is_ip(self._jb_ip):
            problems.append('juicebox_ip is not a valid address')
        if self._auto_redirect and not _is_ip(self._eisy_ip):
            problems.append('eisy_ip is not a valid address')
        try:
            if problems:
                self.poly.Notices['jb_cfg'] = 'JuiceBox: ' + '; '.join(problems) + '. Fix it in the plugin settings.'
            else:
                self.poly.Notices.delete('jb_cfg')
        except Exception:
            pass
        self._report_limits()

    def _load_state(self):
        try:
            with open(self._state_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_state(self):
        try:
            os.makedirs(os.path.dirname(self._state_file), exist_ok=True)
            with open(self._state_file, 'w', encoding='utf-8') as f:
                json.dump({'stopped': self._stopped, 'limit': self._limit, 'day': self._day,
                           'restarts': self._restarts, 'min_volt': self._min_volt,
                           'last': self._last, 'ref': self._ref, 'last_charge_ts': self._last_charge_ts,
                           'plugged_since': self._plugged_since, 'last_end_ts': self._last_end_ts, 'sess': self._sess}, f)
        except Exception as ex:
            LOGGER.warning('JuiceBox: could not save state: %s', ex)

    def _amps_to_send(self):
        online = 0 if self._stopped else self._limit
        offline = 0 if (self._stopped and self._stop_offline) else self._offline_limit
        return online, offline

    def _report_limits(self):
        try:
            online, offline = self._amps_to_send()
            self.setDriver('LIMIT_ON', online, True, True)
            self.setDriver('LIMIT_OFF', offline, True, True)
            self.setDriver('ALLOWED', 0 if self._stopped else 1, True, True)
            self.setDriver('RESTARTS', self._restarts, True, True)
            if self._min_volt is not None:
                self.setDriver('MIN_VOLT', self._min_volt, True, True)
        except Exception:
            pass

    # ---- vehicle node and charge sessions
    def attach_vehicle(self, node):
        self._vehicle = node
        self._report_vehicle()

    def _v(self, drv, val):
        v = self._vehicle
        if v is not None:
            try:
                v.setDriver(drv, val, True, True)
            except Exception:
                pass

    def _hhmm(self, ts):
        return int(time.strftime('%H%M', time.localtime(ts))) if ts else 0

    def _show_times(self):
        """Last start and end as HHMM on the vehicle node, and the full dates in a plugin notice."""
        last = self._last or {}
        start = self._sess['start'] if self._sess else last.get('start')
        end = 0 if self._sess else last.get('ts')
        self._v('LAST_START', self._hhmm(start))
        self._v('LAST_END', self._hhmm(end))
        try:
            fmt = '%Y-%m-%d %H:%M'
            if self._sess:
                txt = 'JuiceBox: charging since %s.' % time.strftime(fmt, time.localtime(start))
            elif last.get('ts'):
                names = {2: 'complete', 3: 'stopped by command', 4: 'charger error', 5: 'unplugged early', 6: 'ended early'}
                txt = 'JuiceBox: last charge started %s, ended %s: %s kWh in %s minutes, %s.' % (
                    time.strftime(fmt, time.localtime(start)) if start else 'unknown',
                    time.strftime(fmt, time.localtime(end)), last.get('kwh'), last.get('min'), names.get(last.get('result'), 'ended'))
            else:
                return
            self.poly.Notices['jb_last'] = txt
        except Exception:
            pass

    def _log_event(self, event, **extra):
        """Append one line to persist/charge_log.jsonl and to the plugin log."""
        rec = {'time': time.strftime('%Y-%m-%d %H:%M:%S'), 'event': event}
        rec.update(extra)
        LOGGER.warning('JuiceBox event: %s %s', event, ' '.join('%s=%s' % (k, v) for k, v in extra.items()))
        try:
            os.makedirs(os.path.dirname(self._log_file), exist_ok=True)
            with open(self._log_file, 'a', encoding='utf-8') as f:
                f.write(json.dumps(rec) + '\n')
            try:
                with open(self._log_file, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
                if len(lines) > 600:
                    with open(self._log_file, 'w', encoding='utf-8') as f:
                        f.writelines(lines[-500:])
            except Exception:
                pass
        except Exception as ex:
            LOGGER.warning('JuiceBox: could not write the charge log: %s', ex)

    def _set_min(self, drv, val):
        if self._mins.get(drv) != val:
            self._mins[drv] = val
            self._v(drv, val)

    def _update_minutes(self):
        now = time.time()
        self._set_min('PLUG_MIN', int((now - self._plugged_since) / 60) if self._plugged_since else 0)
        self._set_min('END_MIN', int((now - self._last_end_ts) / 60) if self._last_end_ts else 0)

    def _report_vehicle(self):
        last, ref = self._last or {}, self._ref or {}
        self._v('RESULT', 1 if self._sess else (_int(last.get('result'), 0, 0, 6) if last else 0))
        self._v('LAST_KWH', last.get('kwh', 0) or 0)
        self._v('LAST_MIN', last.get('min', 0) or 0)
        self._v('END_AMPS', last.get('end_amps', 0) or 0)
        self._v('REF_KWH', ref.get('kwh', 0) or 0)
        self._report_pct()
        self._show_times()
        self._chg12 = None
        self._update_chg12()

    def _report_pct(self):
        last, ref = self._last or {}, self._ref or {}
        if last.get('kwh') and ref.get('kwh'):
            self._v('PCT_REF', min(300, int(round(100.0 * last['kwh'] / ref['kwh']))))
        else:
            self._v('PCT_REF', 0)

    def _update_chg12(self):
        val = 1 if (self._last_charge_ts and time.time() - self._last_charge_ts < 43200) else 0
        if val != self._chg12:
            self._chg12 = val
            self._v('CHG12', val)

    def _track(self, st, m):
        now = time.time()
        prev = self._prev_state
        self._prev_state = st
        self._v('ST', st if st in (0, 1, 2, 5) else 0)
        self._v('PLUGGED', 1 if st in (1, 2) else 0)
        if st in (1, 2) and self._plugged_since is None:
            self._plugged_since = now
            self._log_event('plugged_in', state=st)
            self._save_state()
        elif st == 0 and self._plugged_since is not None:
            self._plugged_since = None
            self._log_event('unplugged')
            self._save_state()
        if st == 2:
            self._end_since = None
            if prev != 2 or self._sess is None:
                if self._sess is None:
                    self._sess = {'start': now, 'kwh': 0.0, 'amps': []}
                    self._v('RESULT', 1)
                    self._log_event('charging_started', amps=m['amps'], volts=m['volts'])
                    self._save_state()
                    self._show_times()
            s = self._sess
            kwh = m['session_kwh']
            if kwh is not None and kwh > s['kwh']:
                s['kwh'] = kwh
            if m['amps'] > 0:
                s['amps'] = (s['amps'] + [m['amps']])[-6:]
            self._last_charge_ts = now
            if now - getattr(self, '_sess_saved', 0) > 60:
                self._sess_saved = now
                self._save_state()
            self._v('CHARGING', 1)
            self._update_chg12()
        else:
            self._v('CHARGING', 0)
            if self._sess is not None:
                if st in (0, 5):
                    self._finish(st, now)
                else:
                    if self._end_since is None:
                        self._end_since = now
                    elif now - self._end_since >= 180:
                        self._finish(st, self._end_since)

    def _finish(self, st, when):
        s = self._sess
        self._sess = None
        self._end_since = None
        mins = int(round((when - s['start']) / 60.0))
        end_amps = s['amps'][-1] if s['amps'] else 0.0
        if st == 5:
            result = 4
        elif st == 0:
            result = 5
        elif self._stopped or when - self._stop_ts < 300:
            result = 3
        else:
            result = 2
            ref_end = self._ref.get('end_amps') if self._ref else None
            if ref_end is not None and end_amps > ref_end * 1.5 + 2:
                result = 6
        self._last = {'kwh': round(s['kwh'], 2), 'min': mins, 'end_amps': end_amps, 'result': result, 'ts': when, 'start': s['start']}
        self._last_end_ts = when
        names = {2: 'complete', 3: 'stopped by command', 4: 'charger error', 5: 'unplugged early', 6: 'ended early'}
        self._log_event('charging_stopped', result=names.get(result), kwh=round(s['kwh'], 2), minutes=mins, end_amps=end_amps,
                        started=time.strftime('%H:%M:%S', time.localtime(s['start'])))
        self._save_state()
        self._report_vehicle()

    def mark_full(self):
        last = self._last or {}
        if not last.get('kwh'):
            LOGGER.warning('JuiceBox: Mark Last Charge As Full: no finished charge on record')
            return
        self._ref = {'kwh': last['kwh'], 'end_amps': last.get('end_amps', 0.0), 'min': last.get('min', 0), 'ts': time.time()}
        self._save_state()
        LOGGER.warning('JuiceBox: reference full charge saved: %.2f kWh, %s min, %.1f A at the end', self._ref['kwh'], self._ref['min'], self._ref['end_amps'])
        self._report_vehicle()

    # ---- life cycle
    def begin(self):
        if self._started:
            return
        self._started = True
        self._stop.clear()
        for fn in (self._udp_loop, self._telnet_loop, self._watch_loop):
            threading.Thread(target=fn, daemon=True).start()

    def shutdown(self):
        self._stop.set()
        try:
            self._tel_drop()
        except Exception:
            pass
        s = self._sock
        if s:
            try:
                s.close()
            except Exception:
                pass

    # ---- UDP listener
    def _bind(self, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', port))
        s.settimeout(2.0)
        return s

    def _udp_loop(self):
        time.sleep(3)
        while not self._stop.is_set():
            port = self._udp_port
            try:
                sock = self._bind(port)
            except OSError as ex:
                LOGGER.error('JuiceBox: cannot listen on UDP %s: %s', port, ex)
                try:
                    self.poly.Notices['jb_udp'] = 'JuiceBox: cannot listen on UDP port %s (%s). Change udp_port in the settings.' % (port, ex)
                except Exception:
                    pass
                self._stop.wait(30)
                continue
            try:
                self.poly.Notices.delete('jb_udp')
            except Exception:
                pass
            self._sock = sock
            LOGGER.info('JuiceBox: listening on UDP %s', port)
            while not self._stop.is_set() and port == self._udp_port:
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    self._handle(data, addr, sock)
                except Exception as ex:
                    LOGGER.warning('JuiceBox: message handling failed: %s', ex)
            try:
                sock.close()
            except Exception:
                pass

    def _handle(self, data, addr, sock):
        try:
            kind, msg = parse(data)
        except ValueError as ex:
            LOGGER.warning('JuiceBox: unusable message: %s', ex)
            return
        if kind == 'encrypted':
            if not self._encrypted_warned:
                self._encrypted_warned = True
                LOGGER.error('JuiceBox: firmware %s uses encrypted messages, not supported', msg)
                try:
                    self.poly.Notices['jb_enc'] = 'JuiceBox firmware %s uses encrypted messages. Reboot the JuiceBox with no internet, then check again.' % msg
                except Exception:
                    pass
            return
        if kind == 'debug':
            LOGGER.debug('JuiceBox debug: %s', msg)
            if 'BOT:' in str(msg):
                self._power_event('charger restarted')
                self._restarts += 1
                self.setDriver('RESTARTS', self._restarts, True, True)
                self._save_state()
            return
        self._last_rx = time.time()
        self._set_online(1)
        if self._link != 0 or self._tries:
            self._tries = 0
            self._set_link(0)
        self._publish(msg)
        self._counter = (self._counter + 1) % 1000
        online_amps, offline_amps = self._amps_to_send()
        reply = build_command(online_amps, offline_amps, self._counter, msg['new_protocol'])
        sock.sendto(reply.encode('ascii'), addr)

    def _set_online(self, value):
        if self._online != value:
            self._online = value
            self.setDriver('ONLINE', value, True, True)
            LOGGER.warning('JuiceBox: charger is %s', 'online' if value else 'OFFLINE')

    def _publish(self, m):
        st = m['state']
        if st in (0, 1, 2, 5):
            self.setDriver('ST', st, True, True)
            self.setDriver('PLUGGED_IN', 1 if st in (1, 2) else 0, True, True)
            self.setDriver('CHARGING', 1 if st == 2 else 0, True, True)
            self.setDriver('FAULT', 1 if st == 5 else 0, True, True)
            try:
                if st == 5:
                    self.poly.Notices['jb_fault'] = 'JuiceBox reports an error (status 5). Check the charger and the car.'
                else:
                    self.poly.Notices.delete('jb_fault')
            except Exception:
                pass
        if st in (0, 1, 2, 5):
            self._track(st, m)
        if m.get('code') is not None:
            self.setDriver('STATUS_CODE', m['code'], True, True)
        v = m['volts']
        if v is not None and v > 20:
            if self._min_volt is None or v < self._min_volt:
                self._min_volt = v
                self.setDriver('MIN_VOLT', v, True, True)
                self._save_state()
            low = v < self._low_volts
            if low and not self._low_active:
                self._power_event('low line voltage %.1f V' % v)
            if low != self._low_active:
                self._low_active = low
                self.setDriver('LOW_VOLT', 1 if low else 0, True, True)
        up = m.get('uptime')
        if up is not None:
            if self._last_u is not None and up < self._last_u - 5:
                self._power_event('charger restarted (its uptime counter went back to %d)' % up)
                self._restarts += 1
                self.setDriver('RESTARTS', self._restarts, True, True)
                self._save_state()
            self._last_u = up
        pairs = (('CC', m['amps']), ('CV', m['volts']), ('CPW', m['watts']),
                 ('SESSION_KWH', m['session_kwh']), ('TPW', m['lifetime_kwh']),
                 ('CLITEMP', m['temp_f']), ('FREQ', m['frequency']), ('RATED_AMPS', m['rated']),
                 ('CHG_ON', m.get('lim_on')), ('CHG_OFF', m.get('lim_off')))
        for drv, val in pairs:
            if val is not None:
                self.setDriver(drv, val, True, True)

    def _power_event(self, why):
        self._event_until = time.time() + self._event_minutes * 60
        self.setDriver('POWER_EVENT', 1, True, True)
        LOGGER.warning('JuiceBox: power event: %s', why)
        try:
            self.poly.Notices['jb_power'] = 'JuiceBox power event at %s: %s.' % (time.strftime('%H:%M'), why)
        except Exception:
            pass

    def _clear_event(self):
        self._event_until = 0.0
        self.setDriver('POWER_EVENT', 0, True, True)
        try:
            self.poly.Notices.delete('jb_power')
        except Exception:
            pass

    def _watch_loop(self):
        while not self._stop.wait(5):
            day = time.strftime('%Y%m%d')
            if day != self._day:
                self._day = day
                self._restarts = 0
                self._min_volt = None
                self._save_state()
                self._report_limits()
            if self._event_until and time.time() >= self._event_until:
                self._clear_event()
            now = time.time()
            self._update_chg12()
            self._update_minutes()
            if self._online and now - self._last_rx > OFFLINE_AFTER_S:
                self._set_online(0)
                for drv in ('CC', 'CPW'):
                    self.setDriver(drv, 0, True, True)
            elif self._online is None and now - self._begin_time > 90:
                self._set_online(0)     # never heard from the charger since the plugin started
            if (self._online == 0 and self._keep_redirect and not self._recovering and self._auto_redirect
                    and now - self._last_try >= 120 and _is_ip(self._jb_ip) and _is_ip(self._eisy_ip)):
                self._last_try = now
                self._recovering = True
                threading.Thread(target=self._recover, daemon=True).start()

    # ---- link watch and automatic reconnect
    def _set_link(self, value):
        self._link = value
        self.setDriver('LINK', value, True, True)
        try:
            if value == 2:
                self.poly.Notices['jb_link'] = 'JuiceBox is not answering: no data and its console does not respond. Check the charger power and Wi-Fi. The plugin keeps trying every 2 minutes.'
            elif value == 3:
                self.poly.Notices['jb_link'] = 'JuiceBox answers its console but sends no data after %d reconnect tries. Power-cycle the charger (breaker off and on).' % self._tries
            elif value == 0:
                self.poly.Notices.delete('jb_link')
        except Exception:
            pass

    def _tel_get(self):
        if self._tel is None:
            self._tel = tel_open(self._jb_ip, self._tel_port)
        return self._tel

    def _tel_drop(self):
        t = self._tel
        self._tel = None
        tel_close(t)

    def _recover(self):
        try:
            self._tries += 1
            self._reconn += 1
            self.setDriver('RECONN', self._reconn, True, True)
            LOGGER.warning('JuiceBox: no data, trying to reconnect (try %d)', self._tries)
            try:
                with self._tel_lock:
                    self._tel_drop()
                    try:
                        t = self._tel_get()
                        tel_streams(t)
                        tel_point(t, self._eisy_ip, self._udp_port)
                        self._set_redirect(tel_streams(t))
                    except Exception:
                        self._tel_drop()
                        raise
            except Exception as ex:
                LOGGER.warning('JuiceBox: charger console unreachable: %s', ex)
                self._set_link(2)
                return
            self._set_link(1 if self._tries < 3 else 3)
        finally:
            self._recovering = False

    # ---- telnet keeper (points the JuiceBox data stream at the eisy)
    def _target(self):
        return '%s:%d' % (self._eisy_ip, self._udp_port)

    def _set_redirect(self, streams):
        target = self._target()
        dests = [d for _i, d in streams]
        if dests == [target]:
            val = 1
        elif not dests:
            val = 3
        else:
            val = 2
        self.setDriver('REDIRECT', val, True, True)
        return val

    def _telnet_loop(self):
        self._stop.wait(8)
        while not self._stop.is_set():
            if self._auto_redirect and _is_ip(self._jb_ip) and _is_ip(self._eisy_ip):
                try:
                    self._keep_once()
                except Exception as ex:
                    LOGGER.warning('JuiceBox: telnet check failed: %s', ex)
                    self.setDriver('REDIRECT', 0, True, True)
            self._stop.wait(30)

    def _keep_once(self):
        with self._tel_lock:
            try:
                t = self._tel_get()
                streams = tel_streams(t)
                if self._keep_redirect and [d for _i, d in streams] != [self._target()]:
                    LOGGER.warning('JuiceBox: pointing data stream at %s (was %s)', self._target(), streams)
                    tel_point(t, self._eisy_ip, self._udp_port)
                    streams = tel_streams(t)
                self._set_redirect(streams)
            except Exception:
                self._tel_drop()
                raise

    # ---- commands
    def _arg(self, command):
        val = command.get('value')
        if val is None:
            q = command.get('query') or {}
            if isinstance(q, dict) and q:
                val = list(q.values())[0]
        return val

    def setlimit(self, command=None, *args):
        n = _int(self._arg(command or {}), None, 6, 40)
        if n is None:
            LOGGER.warning('JuiceBox: SETLIMIT needs a value from 6 to 40 amps')
            return
        self._limit = n
        self._save_state()
        LOGGER.warning('JuiceBox: charge limit set to %d A%s', n, ' (charging is stopped, limit used at the next Start Charging)' if self._stopped else '')
        self._report_limits()

    def stop_charging(self, command=None, *args):
        self._stopped = True
        self._stop_ts = time.time()
        self._save_state()
        LOGGER.warning('JuiceBox: Stop Charging (0 A sent on every reply)')
        self._report_limits()

    def start_charging(self, command=None, *args):
        self._stopped = False
        self._save_state()
        LOGGER.warning('JuiceBox: Start Charging at %d A', self._limit)
        self._report_limits()

    def reconnect(self, command=None, *args):
        if self._recovering or not (_is_ip(self._jb_ip) and _is_ip(self._eisy_ip)):
            return
        self._keep_redirect = True
        self._last_try = time.time()
        self._recovering = True
        threading.Thread(target=self._recover, daemon=True).start()

    def clearevent(self, command=None, *args):
        self._clear_event()

    def repoint(self, command=None, *args):
        self._keep_redirect = True
        threading.Thread(target=self._safe_keep, daemon=True).start()

    def _safe_keep(self):
        try:
            if _is_ip(self._jb_ip) and _is_ip(self._eisy_ip):
                self._keep_once()
        except Exception as ex:
            LOGGER.warning('JuiceBox: repoint failed: %s', ex)

    def restorecloud(self, command=None, *args):
        self._keep_redirect = False
        threading.Thread(target=self._cloud, daemon=True).start()

    def _cloud(self):
        try:
            with self._tel_lock:
                try:
                    t = self._tel_get()
                    tel_point(t, CLOUD_HOST, CLOUD_PORT)
                    self._set_redirect(tel_streams(t))
                except Exception:
                    self._tel_drop()
                    raise
            LOGGER.warning('JuiceBox: data stream pointed back at %s:%d; automatic redirect is OFF until REPOINT or a plugin restart', CLOUD_HOST, CLOUD_PORT)
        except Exception as ex:
            LOGGER.warning('JuiceBox: restore cloud failed: %s', ex)

    def query(self, command=None):
        self.reportDrivers()

    commands = {
        'SETLIMIT': setlimit,
        'START': start_charging,
        'STOP': stop_charging,
        'CLEAREVENT': clearevent,
        'RECONNECT': reconnect,
        'REPOINT': repoint,
        'RESTORECLOUD': restorecloud,
    }
