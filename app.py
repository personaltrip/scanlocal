import nmap
from flask import Flask, render_template, request, jsonify, Response, stream_with_context
import socket
import struct
from wakeonlan import send_magic_packet
from mac_vendor_lookup import MacLookup
import os
import threading
import time
import json
import queue
import sys
import subprocess

app = Flask(__name__)

# --- 辅助函数 ---
def log(msg):
    timestamp = time.strftime("%H:%M:%S")
    print(f"[{timestamp}] {msg}", file=sys.stdout, flush=True)

scan_queue = queue.Queue()
is_scanning = False

try:
    cache_dir = os.path.expanduser('~/.cache')
    if not os.path.exists(cache_dir): os.makedirs(cache_dir)
except: pass

mac_lookup = None
try:
    mac_lookup = MacLookup()
    try: mac_lookup.update_vendors()
    except: pass
except: mac_lookup = None

def ip_to_int(ip):
    try: return struct.unpack("!I", socket.inet_aton(ip))[0]
    except: return 0

def get_default_gateway():
    try:
        with open("/proc/net/route") as fh:
            for line in fh:
                fields = line.strip().split()
                if fields[1] != '00000000' or not int(fields[3], 16) & 2: continue
                return socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
    except: return None

# --- 扫描线程 (列表扫描: 极速模式) ---
def run_scan_thread(target):
    global is_scanning
    nm = nmap.PortScanner()
    
    scan_queue.put(json.dumps({'status': 'start', 'msg': f'正在启动引擎...'}))
    
    # 极速参数: Ping + ARP + 无DNS (最快发现设备)
    args = '-sn -PR -n' 
    if '/24' in target or '/16' in target:
        args += ' -T4 --min-parallelism 10'

    try:
        log(f"列表扫描开始: {target}")
        scan_queue.put(json.dumps({'status': 'progress', 'percent': 10, 'msg': '正在探测在线设备...'}))
        
        nm.scan(hosts=target, arguments=args)
        
        if not nm.all_hosts() and not is_scanning:
            raise Exception("扫描被手动终止")
            
        scan_queue.put(json.dumps({'status': 'progress', 'percent': 50, 'msg': '正在匹配厂商库...'}))
        
        hosts_list = []
        total_hosts = len(nm.all_hosts())
        processed = 0

        for host in nm.all_hosts():
            if not is_scanning: raise Exception("扫描被手动终止")

            processed += 1
            current_progress = 50 + int((processed / total_hosts) * 40)
            if processed % 5 == 0 or processed == total_hosts:
                scan_queue.put(json.dumps({
                    'status': 'progress', 
                    'percent': current_progress, 
                    'msg': f'正在分析 {host}...'
                }))

            mac = nm[host]['addresses'].get('mac', '')
            vendor = nm[host]['vendor'].get(mac, '')
            if not vendor and mac and mac_lookup:
                try: vendor = mac_lookup.lookup(mac)
                except: vendor = "Unknown"
            
            # 列表模式不查主机名，保持速度
            hostname = ""
            
            # 类型推断
            v_lower = str(vendor).lower()
            dtype = "Generic"
            if "raspberry" in v_lower: dtype = "Raspberry Pi"
            elif "apple" in v_lower: dtype = "Apple Device"
            elif "hikvision" in v_lower: dtype = "Camera"
            elif "espressif" in v_lower: dtype = "ESP IoT"
            elif "synology" in v_lower: dtype = "NAS"
            elif "qnap" in v_lower: dtype = "NAS"
            
            hosts_list.append({
                'ip': host, 'mac': mac, 'hostname': hostname, 
                'vendor': vendor or "Unknown", 'type': dtype, 'status': nm[host].state()
            })
            
        hosts_list.sort(key=lambda x: ip_to_int(x['ip']))
        scan_queue.put(json.dumps({'status': 'complete', 'percent': 100, 'data': hosts_list}))
        
    except Exception as e:
        log(f"扫描异常: {e}")
        err_msg = str(e)
        if "PortScannerError" in err_msg or "扫描被手动终止" in err_msg:
            err_msg = "扫描已终止"
        scan_queue.put(json.dumps({'status': 'error', 'msg': err_msg}))
    finally:
        is_scanning = False

# --- 路由 ---
@app.route('/')
def index():
    return render_template('index.html', default_subnet="192.168.1.0/24")

@app.route('/start_scan', methods=['POST'])
def start_scan():
    global is_scanning
    if is_scanning:
        return jsonify({'status': 'busy', 'msg': '已有扫描正在进行中'})
    
    target = request.json.get('target')
    
    with scan_queue.mutex:
        scan_queue.queue.clear()
        
    is_scanning = True
    thread = threading.Thread(target=run_scan_thread, args=(target,))
    thread.daemon = True
    thread.start()
    
    return jsonify({'status': 'started'})

@app.route('/stop_scan', methods=['POST'])
def stop_scan():
    global is_scanning
    is_scanning = False
    try: subprocess.run(["pkill", "nmap"], check=False)
    except: pass
    with scan_queue.mutex: scan_queue.queue.clear()
    return jsonify({'status': 'stopped'})

@app.route('/stream')
def stream():
    def event_stream():
        while True:
            try:
                message = scan_queue.get(timeout=2)
                yield f"data: {message}\n\n"
                msg_json = json.loads(message)
                if msg_json['status'] in ['complete', 'error']:
                    break
            except queue.Empty:
                yield ": keep-alive\n\n"
    return Response(stream_with_context(event_stream()), mimetype="text/event-stream")

# --- 详情扫描 (深度增强版 -A -T4) ---
@app.route('/scan_detail', methods=['POST'])
def scan_detail():
    ip = request.json.get('ip')
    nm = nmap.PortScanner()
    try: 
        # 核心：使用 -A 全面扫描，配合 -T4 快速时序
        nm.scan(ip, arguments='-A -T4')
    except Exception as e: return jsonify({'error': str(e)}), 500
    
    if ip not in nm.all_hosts(): return jsonify({'error': 'Host down'}), 404
    
    host_data = nm[ip]
    ports_info = []
    
    if 'tcp' in host_data:
        for p, info in host_data['tcp'].items():
            if info['state'] == 'open':
                service_data = {
                    'port': p,
                    'name': info.get('name', ''),
                    'product': info.get('product', ''),
                    'version': info.get('version', ''),
                    'extrainfo': info.get('extrainfo', ''),
                    'scripts': [] 
                }
                # 提取脚本输出
                if 'script' in info:
                    for script_id, output in info['script'].items():
                        service_data['scripts'].append({'id': script_id, 'output': output})
                ports_info.append(service_data)

    os_info = "Unknown"
    if 'osmatch' in host_data and host_data['osmatch']:
        best_match = host_data['osmatch'][0]
        os_info = f"{best_match['name']} ({best_match['accuracy']}%)"
        
    return jsonify({'os': os_info, 'ports': ports_info})

@app.route('/wake', methods=['POST'])
def wake_device():
    mac = request.json.get('mac')
    try: send_magic_packet(mac); return jsonify({'msg': 'OK'})
    except Exception as e: return jsonify({'msg': str(e)})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5002, debug=True, threaded=True)
