# Core Python imports
import json
import logging
import os
import random
import socket
import subprocess
import threading
import time
import warnings
from collections import deque, defaultdict
from datetime import datetime, timedelta
from queue import Queue
from typing import Set, Dict, Any, Optional, Union, List, Tuple

# Third-party imports
import numpy as np
import pandas as pd
from websocket_server import WebSocketServer

# Machine Learning imports
try:
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import train_test_split
    import joblib
    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False
    print("Warning: Some ML dependencies are not available. Some features may be limited.")
    
    # Create dummy classes for type hints when ML is not available
    class DummyModel:
        def predict(self, X):
            return np.zeros(len(X) if hasattr(X, '__len__') else 1)
        
        def predict_proba(self, X):
            # Return probabilities: [class_0_prob, class_1_prob]
            # Always return low threat probability (0.1) for dummy model
            size = len(X) if hasattr(X, '__len__') else 1
            return np.array([[0.9, 0.1]] * size)
            
    RandomForestClassifier = DummyModel
    GradientBoostingClassifier = DummyModel

# Scapy imports - only import what's available
from scapy.all import (
    sniff, IP, TCP, UDP, ICMP, ARP, DNS,
    Ether, DHCP, Raw, conf
)

# Import protocol-specific modules that aren't in scapy.all
try:
    from scapy.layers.inet import IGMP
except ImportError:
    IGMP = None

try:
    from scapy.layers.inet6 import IPv6, ICMPv6
except ImportError:
    ICMPv6 = None

# Initialize protocol handlers
HTTP = None
HTTPS = None
TLS = None
try:
    from scapy.layers.http import HTTP as HTTP_LAYER, HTTPRequest, HTTPResponse
    HTTP = HTTP_LAYER
    HTTPS = HTTP_LAYER
except ImportError:
    try:
        from scapy.layers.http import HTTP as HTTP_LAYER
        HTTP = HTTP_LAYER
        HTTPS = HTTP_LAYER
    except ImportError:
        print("Info: HTTP/HTTPS modules not available - some protocol detection may be limited")

# Try to import TLS/SSL related modules
try:
    from scapy.layers.tls.record import TLS as TLS_LAYER
    TLS = TLS_LAYER
    SSL = TLS_LAYER
except ImportError:
    try:
        from scapy.layers.tls import TLS as TLS_LAYER
        TLS = TLS_LAYER
        SSL = TLS_LAYER
    except ImportError:
        print("Info: TLS/SSL modules not available - some protocol detection may be limited")

# Protocol dictionary to store available protocols
PROTOCOLS = {
    'SMTP': None,
    'FTP': None,
    'SSH': None,
    'NTP': None,
    'SNMP': None,
    'RDP': None,
    'SMB': None,
    'BOOTP': None,
    'TFTP': None,
    'NBNS': None,
    'LLMNR': None,
    'NetBIOS': None
}

# Try to import other optional protocols
for proto in PROTOCOLS:
    try:
        PROTOCOLS[proto] = getattr(__import__('scapy.layers.inet').layers.inet, proto, None) or \
                          getattr(__import__('scapy.layers.dns').layers.dns, proto, None) or \
                          getattr(__import__('scapy.layers.netbios').layers.netbios, proto, None) or \
                          getattr(__import__('scapy.layers.netbios').layers.netbios, proto.upper(), None)
    except (ImportError, AttributeError):
        pass

try:
    from scapy.layers.tls.record import TLS
except ImportError:
    pass

# Configure Scapy to be less verbose
conf.verb = 0

# Suppress warnings
warnings.filterwarnings('ignore')

# Protocol constants for better readability
PROTO_TCP = 'TCP'
PROTO_UDP = 'UDP'
PROTO_ICMP = 'ICMP'
PROTO_ICMPV6 = 'ICMPv6'
PROTO_IGMP = 'IGMP'
PROTO_ARP = 'ARP'
PROTO_DNS = 'DNS'
PROTO_HTTP = 'HTTP'
PROTO_HTTPS = 'HTTPS'
PROTO_SMTP = 'SMTP'
PROTO_FTP = 'FTP'
PROTO_SSH = 'SSH'
PROTO_TLS = 'TLS'
PROTO_TLS_1_2 = 'TLSv1.2'
PROTO_TLS_1_3 = 'TLSv1.3'
PROTO_MDNS = 'MDNS'

# Constants
PACKET_BUFFER_SIZE = 1000
THREAT_HISTORY_SIZE = 1000
ALERT_HISTORY_SIZE = 100
MODEL_PATH = 'models/network_threat_model.joblib'

class NetworkSecurityBackend:
    def __init__(self):
        self.logger = self._setup_logging()
        self.is_monitoring = False
        self.packet_buffer = deque(maxlen=PACKET_BUFFER_SIZE)
        self.threat_history = deque(maxlen=THREAT_HISTORY_SIZE)
        self.alert_history = deque(maxlen=ALERT_HISTORY_SIZE)
        
        # ML components
        self.model = self._load_or_train_model()
        self.scaler = StandardScaler()
        # Initialize scaler with reasonable default values for network features
        # (ip_len, ttl, sport, dport) - using realistic network packet ranges
        np.random.seed(42)  # For reproducibility
        default_features = np.random.rand(100, 4) * np.array([1500, 64, 65535, 65535])
        self.scaler.fit(default_features)
        
        # Performance metrics
        self.packets_processed = 0
        self.threats_detected = 0
        self.start_time = None
        
        # WebSocket setup
        self.ws_clients = set()
        self._event_loop = None
        self._ws_server = None
        
        self.logger.info("Backend system initialized")
    
    @classmethod
    async def create(cls):
        """Create and initialize a new NetworkSecurityBackend instance asynchronously"""
        instance = cls()
        await instance.initialize()
        return instance
    
    async def initialize(self):
        """Initialize async components"""
        self._event_loop = asyncio.get_running_loop()
        await self._start_websocket_server()
    
    async def process_packet_async(self, packet_data):
        """Process packet data asynchronously"""
        if packet_data is None:
            return None
        
        try:
            features = self._extract_packet_features(packet_data)
            if features is not None:
                threat_score = self._analyze_packet(features)
                return {
                    'timestamp': datetime.now().isoformat(),
                    'threat_score': threat_score,
                    'features': features.tolist() if hasattr(features, 'tolist') else features,
                    'raw_data': packet_data
                }
        except Exception as e:
            self.logger.error(f"Error processing packet: {str(e)}")
        return None

    def get_status_dict(self):
        """Get current status as a dictionary"""
        return {
            'is_monitoring': self.is_monitoring,
            'packets_processed': self.packets_processed,
            'threats_detected': self.threats_detected,
            'packet_buffer_size': len(self.packet_buffer),
            'threat_history_size': len(self.threat_history),
            'uptime': str(datetime.now() - self.start_time) if self.start_time else "Not started",
            'timestamp': datetime.now().isoformat(),
            'recent_alerts': [
                {
                    'timestamp': alert['timestamp'].isoformat(),
                    'threat_score': alert['threat_score'],
                    'details': alert.get('details', {})
                }
                for alert in list(self.alert_history)[-5:]  # Only send last 5 alerts
            ]
        }
        
    async def _start_websocket_server(self):
        """Start WebSocket server for real-time updates"""
        async def handle_websocket(websocket, path):
            # Register new client
            self.ws_clients.add(websocket)
            self.logger.info(f"New WebSocket client connected. Total clients: {len(self.ws_clients)}")
            try:
                # Send initial status
                await websocket.send(json.dumps({
                    'type': 'status_update',
                    'data': self.get_status_dict()
                }))
                
                # Keep connection open
                async for message in websocket:
                    # Handle incoming messages if needed
                    pass
                    
            except websockets.exceptions.ConnectionClosed:
                self.logger.info("WebSocket client disconnected")
            except Exception as e:
                self.logger.error(f"WebSocket error: {str(e)}")
            finally:
                # Unregister client
                if websocket in self.ws_clients:
                    self.ws_clients.remove(websocket)
        
        try:
            # Start WebSocket server
            self._ws_server = await websockets.serve(
                handle_websocket,
                '0.0.0.0',  # Listen on all interfaces
                8765,
                ping_interval=20,
                ping_timeout=10
            )
            self.logger.info("WebSocket server started on ws://0.0.0.0:8765")
            return True
        except Exception as e:
            self.logger.error(f"Failed to start WebSocket server: {str(e)}")
            return False
    
    def _setup_logging(self):
        """Configure logging for the backend system"""
        # Create logs directory if it doesn't exist
        log_dir = 'logs'
        if not os.path.exists(log_dir):
            os.makedirs(log_dir)
            
        logger = logging.getLogger('NetworkSecurity')
        logger.setLevel(logging.INFO)
        
        if not logger.handlers:
            log_file = os.path.join(log_dir, 'cyber_attacks.log')
            fh = logging.FileHandler(log_file)
            fh.setLevel(logging.INFO)
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            fh.setFormatter(formatter)
            logger.addHandler(fh)
            
            # Add console handler for development
            ch = logging.StreamHandler()
            ch.setLevel(logging.INFO)
            ch.setFormatter(formatter)
            logger.addHandler(ch)
        
        return logger
    
    def _load_or_train_model(self):
        """Load existing model or train a new one if not found"""
        if not ML_AVAILABLE:
            self.logger.warning("ML dependencies not available. Using dummy models.")
            return {
                'random_forest': RandomForestClassifier(),
                'gradient_boost': GradientBoostingClassifier()
            }
            
        try:
            if os.path.exists('models/random_forest_model.joblib') and \
               os.path.exists('models/gradient_boost_model.joblib'):
                self.logger.info("Loading pre-trained models...")
                return {
                    'random_forest': joblib.load('models/random_forest_model.joblib'),
                    'gradient_boost': joblib.load('models/gradient_boost_model.joblib')
                }
            else:
                self.logger.warning("No pre-trained models found. Training new models...")
                return self._train_new_model()
        except Exception as e:
            self.logger.error(f"Error loading models: {str(e)}")
            return self._train_new_model()
    
    def _train_new_model(self):
        """Train new ML models for threat detection using realistic patterns"""
        if not ML_AVAILABLE:
            self.logger.warning("ML dependencies not available. Using rule-based threat detection.")
            return self._create_rule_based_models()
            
        try:
            # Try to load pre-trained realistic models
            if os.path.exists('models/random_forest_model.joblib') and \
               os.path.exists('models/gradient_boost_model.joblib') and \
               os.path.exists('models/scaler.joblib'):
                self.logger.info("Loading pre-trained realistic models...")
                # Load the scaler
                try:
                    self.scaler = joblib.load('models/scaler.joblib')
                    return {
                        'random_forest': joblib.load('models/random_forest_model.joblib'),
                        'gradient_boost': joblib.load('models/gradient_boost_model.joblib')
                    }
                except Exception as e:
                    self.logger.warning(f"Failed to load models due to version incompatibility: {str(e)}")
                    self.logger.warning("Falling back to rule-based threat detection.")
                    return self._create_rule_based_models()
            else:
                self.logger.warning("No pre-trained realistic models found. Using rule-based threat detection.")
                return self._create_rule_based_models()
                
        except Exception as e:
            self.logger.error(f"Error loading realistic models: {str(e)}")
            self.logger.warning("Using rule-based threat detection.")
            return self._create_rule_based_models()
    
    def _create_rule_based_models(self):
        """Create simple rule-based threat detection models"""
        class RuleBasedModel:
            def __init__(self, model_type='random_forest'):
                self.model_type = model_type
                self.feature_names_in_ = ['ip_len', 'ttl', 'sport', 'dport', 'flags', 'window', 'urgent', 'options', 'payload_size', 'packet_rate']
                
            def predict_proba(self, X):
                """Calculate threat probability based on network traffic rules"""
                try:
                    if isinstance(X, np.ndarray):
                        X = X.reshape(-1, len(self.feature_names_in_)) if X.ndim == 1 else X
                    else:
                        X = np.array(X).reshape(-1, len(self.feature_names_in_))
                    
                    probabilities = []
                    for features in X:
                        threat_score = 0.0
                        
                        # Rule 1: Unusual packet sizes
                        ip_len = features[0] if len(features) > 0 else 0
                        if ip_len > 1500 or ip_len < 20:  # Unusually large or small packets
                            threat_score += 0.3
                        
                        # Rule 2: Unusual TTL values
                        ttl = features[1] if len(features) > 1 else 0
                        if ttl == 0 or ttl > 255:  # Invalid TTL
                            threat_score += 0.2
                        elif ttl < 64:  # Potentially spoofed packets
                            threat_score += 0.1
                        
                        # Rule 3: Suspicious ports
                        sport = features[2] if len(features) > 2 else 0
                        dport = features[3] if len(features) > 3 else 0
                        
                        # Common service ports
                        common_ports = {20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995}
                        # Suspicious ports
                        suspicious_ports = {1337, 31337, 12345, 54321, 9999, 8080, 8000, 8888}
                        
                        if sport in suspicious_ports or dport in suspicious_ports:
                            threat_score += 0.4
                        elif sport not in common_ports and dport not in common_ports:
                            if sport > 49152 or dport > 49152:  # Dynamic/private ports
                                threat_score += 0.1
                        
                        # Rule 4: Packet characteristics
                        window = features[5] if len(features) > 5 else 0
                        if window == 0:  # Null window (potential scan)
                            threat_score += 0.2
                        
                        # Rule 5: Payload analysis
                        payload_size = features[8] if len(features) > 8 else 0
                        if payload_size == 0 and ip_len > 40:  # Empty payload with large packet
                            threat_score += 0.1
                        
                        # Cap the threat score
                        threat_score = min(threat_score, 1.00)
                        
                        # Return probabilities [benign, threat]
                        probabilities.append([1 - threat_score, threat_score])
                    
                    return np.array(probabilities)
                except Exception as e:
                    # Default to low threat if calculation fails
                    return np.array([[0.9, 0.1]] * len(X) if hasattr(X, '__len__') else [[0.9, 0.1]])
            
            def predict(self, X):
                """Return binary prediction based on probability threshold"""
                proba = self.predict_proba(X)
                return (proba[:, 1] > 0.5).astype(int)
        
        return {
            'random_forest': RuleBasedModel('random_forest'),
            'gradient_boost': RuleBasedModel('gradient_boost')
        }
    
    def start_monitoring(self, interface=None):
        """Start real-time network monitoring"""
        if self.is_monitoring:
            self.logger.warning("Monitoring already active")
            return False
            
        self.is_monitoring = True
        self.start_time = datetime.now()
        
        # Start packet capture thread
        self.capture_thread = threading.Thread(target=self._packet_capture_loop, args=(interface,))
        self.capture_thread.daemon = True
        self.capture_thread.start()
        
        self.logger.info(f"Started monitoring on interface: {interface or 'default'}")
        return True
    
    def stop_monitoring(self):
        """Stop network monitoring"""
        self.is_monitoring = False
        if self.capture_thread:
            self.capture_thread.join()
        self.logger.info("Stopped monitoring")
    
    def _packet_capture_loop(self, interface):
        """Main packet capture loop"""
        while self.is_monitoring:
            try:
                sniff(iface=interface, prn=self._process_packet, store=0, count=1)
            except Exception as e:
                self.logger.error(f"Packet capture error: {str(e)}")
                time.sleep(1)
    
    def _get_protocol_by_port(self, proto, port):
        """Determine application protocol based on well-known ports"""
        if not port or port == 'N/A':
            return proto  # Return the transport protocol if no port info
            
        port = int(port)
        port_map = {
            # Common protocols
            20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
            53: 'DNS', 67: 'DHCP-Server', 68: 'DHCP-Client', 69: 'TFTP',
            80: 'HTTP', 88: 'Kerberos', 110: 'POP3', 123: 'NTP', 137: 'NetBIOS-NS',
            138: 'NetBIOS-DGM', 139: 'NetBIOS-SSN', 143: 'IMAP', 161: 'SNMP',
            162: 'SNMP-TRAP', 179: 'BGP', 194: 'IRC', 389: 'LDAP', 443: 'HTTPS',
            445: 'SMB', 465: 'SMTPS', 500: 'ISAKMP', 514: 'Syslog', 515: 'LPD',
            520: 'RIP', 546: 'DHCPv6-Client', 547: 'DHCPv6-Server', 554: 'RTSP',
            563: 'NNTPS', 587: 'SMTP-Submission', 636: 'LDAPS', 666: 'Doom',
            853: 'DNS-over-TLS', 860: 'iSCSI', 873: 'rsync', 902: 'VMware-Server',
            989: 'FTPS-DATA', 990: 'FTPS', 992: 'TelnetS', 993: 'IMAPS', 995: 'POP3S',
            1025: 'NFS', 1080: 'SOCKS', 1194: 'OpenVPN', 1433: 'MSSQL', 1434: 'MSSQL-Monitor',
            1521: 'Oracle-DB', 1701: 'L2TP', 1723: 'PPTP', 1812: 'RADIUS', 1813: 'RADIUS-Accounting',
            2049: 'NFS', 2082: 'cPanel', 2083: 'cPanel-SSL', 2086: 'WHM', 2087: 'WHM-SSL',
            2095: 'cPanel-Webmail', 2096: 'cPanel-Webmail-SSL', 2181: 'ZooKeeper', 2375: 'Docker',
            2376: 'Docker-TLS', 2377: 'Docker-Swarm', 3000: 'Node.js', 3001: 'Node.js-Alt',
            3128: 'Squid', 3260: 'iSCSI-Target', 3306: 'MySQL', 3389: 'RDP', 3690: 'SVN',
            4000: 'Remote-Anything', 4369: 'EPMD', 5000: 'UPnP', 5001: 'Slingbox', 5004: 'RTP',
            5005: 'RTP-Control', 5060: 'SIP', 5061: 'SIP-TLS', 5432: 'PostgreSQL', 5601: 'Kibana',
            5672: 'AMQP', 5900: 'VNC', 5938: 'TeamViewer', 5984: 'CouchDB', 6000: 'X11',
            6379: 'Redis', 6667: 'IRC', 7000: 'Cassandra', 7077: 'Spark', 7199: 'Cassandra-JMX',
            8000: 'HTTP-Alt', 8001: 'HTTP-Alt2', 8008: 'HTTP-Alt3', 8009: 'AJP', 8010: 'HTTP-Alt4',
            8042: 'Hadoop-Node', 8080: 'HTTP-Proxy', 8081: 'HTTP-Alt5', 8088: 'Hue', 8090: 'HTTP-Alt6',
            8096: 'Plex-HTTP', 8140: 'Puppet', 8200: 'Elasticsearch', 8222: 'VMware-Consoles',
            8333: 'Bitcoin', 8334: 'Bitcoin-Testnet', 8443: 'HTTPS-Alt', 8500: 'Consul', 8530: 'Windows-Remote-Shell',
            8765: 'Ganglia', 8888: 'Sun-Answerbook', 9000: 'Hadoop-WebUI', 9001: 'Tor', 9042: 'Cassandra',
            9092: 'Kafka', 9100: 'Printer', 9160: 'Cassandra-Thrift', 9200: 'Elasticsearch', 9300: 'Elasticsearch-Transport',
            9418: 'Git', 9443: 'VMware-Web', 9999: 'Java-Debug', 10000: 'Webmin', 10050: 'Zabbix-Agent',
            10051: 'Zabbix-Server', 10250: 'Kubelet', 10255: 'Kubelet-ReadOnly', 10256: 'Kube-Proxy',
            11211: 'Memcached', 12000: 'Ceph', 12001: 'Ceph', 12489: 'NSClient++', 15672: 'RabbitMQ-Management',
            16010: 'HBase-WebUI', 16379: 'Redis-Sentinel', 18080: 'Jenkins', 20000: 'DNP3', 20560: 'Killing-Floor',
            21025: 'SCP', 22000: 'FAH-Client', 23073: 'Call-of-Duty', 23399: 'Skype', 25565: 'Minecraft',
            25575: 'Minecraft-RCON', 26000: 'Quake', 27015: 'Steam', 27017: 'MongoDB', 27018: 'MongoDB-Web',
            27019: 'MongoDB-Shard', 27020: 'MongoDB-Config', 27374: 'Sub7', 28960: 'Call-of-Duty-2', 31337: 'Back-Orifice',
            32400: 'Plex-Media-Server', 33434: 'Traceroute', 37777: 'Dahua-DVR', 47808: 'BACnet', 49152: 'Supervisor',
            50000: 'SAP-Router', 50030: 'Hadoop-JobTracker', 50060: 'Hadoop-TaskTracker', 50070: 'Hadoop-NameNode',
            50075: 'Hadoop-DataNode', 50090: 'Hadoop-SecondaryNameNode', 54321: 'BO2K', 55000: 'VNC-HTTP', 55553: 'Metasploit',
            60030: 'HBase-Master', 60050: 'HBase-RegionServer'
        }
        
        # Check if port is in our mapping
        if port in port_map:
            return port_map[port]
            
        # Check common port ranges
        if 0 <= port <= 1023:
            return f"{proto}-WellKnown"
        elif 1024 <= port <= 49151:
            return f"{proto}-Registered"
        elif 49152 <= port <= 65535:
            return f"{proto}-Dynamic"
            
        return proto

    def _extract_packet_details(self, packet):
        """Extract detailed information from packet with enhanced protocol detection"""
        details = {
            'proto': 'Unknown',
            'src_ip': 'N/A',
            'dst_ip': 'N/A',
            'sport': 'N/A',
            'dport': 'N/A',
            'ip_len': 0,
            'ttl': 0,
            'transport_proto': 'Unknown',
            'application_proto': 'Unknown'
        }
        
        try:
            # Check for Ethernet frame first
            if Ether in packet:
                eth = packet[Ether]
                if eth.type == 0x0806:  # ARP
                    details.update({
                        'proto': 'ARP',
                        'transport_proto': 'ARP',
                        'application_proto': 'ARP',
                        'src_ip': packet[ARP].psrc if ARP in packet else 'N/A',
                        'dst_ip': packet[ARP].pdst if ARP in packet else 'N/A'
                    })
                    return details
                elif eth.type == 0x86DD:  # IPv6
                    details['transport_proto'] = 'IPv6'
                
            # Process IP packets
            if IP in packet or IPv6 in packet:
                ip_packet = packet[IP] if IP in packet else packet[IPv6]
                
                details.update({
                    'src_ip': ip_packet.src,
                    'dst_ip': ip_packet.dst,
                    'ip_len': ip_packet.len if hasattr(ip_packet, 'len') else 0,
                    'ttl': ip_packet.ttl if hasattr(ip_packet, 'ttl') else 0,
                    'transport_proto': 'IPv4' if IP in packet else 'IPv6'
                })
                
                # Process transport layer protocols
                transport_proto = None
                
                if TCP in packet:
                    transport_proto = 'TCP'
                    tcp = packet[TCP]
                    details.update({
                        'sport': tcp.sport,
                        'dport': tcp.dport,
                        'transport_proto': 'TCP'
                    })
                    
                    # Check for common application protocols over TCP
                    if tcp.dport == 80 or tcp.sport == 80:
                        details['application_proto'] = 'HTTP'
                    elif tcp.dport == 443 or tcp.sport == 443:
                        details['application_proto'] = 'HTTPS'
                    elif tcp.dport == 22 or tcp.sport == 22:
                        details['application_proto'] = 'SSH'
                    elif tcp.dport == 21 or tcp.sport == 21:
                        details['application_proto'] = 'FTP-Control'
                    elif tcp.dport == 23 or tcp.sport == 23:
                        details['application_proto'] = 'Telnet'
                    elif tcp.dport == 25 or tcp.sport == 25:
                        details['application_proto'] = 'SMTP'
                    elif tcp.dport == 53 or tcp.sport == 53:
                        details['application_proto'] = 'DNS'
                    elif tcp.dport == 110 or tcp.sport == 110:
                        details['application_proto'] = 'POP3'
                    elif tcp.dport == 143 or tcp.sport == 143:
                        details['application_proto'] = 'IMAP'
                    elif tcp.dport == 445 or tcp.sport == 445:
                        details['application_proto'] = 'SMB'
                    elif tcp.dport == 993 or tcp.sport == 993:
                        details['application_proto'] = 'IMAPS'
                    elif tcp.dport == 995 or tcp.sport == 995:
                        details['application_proto'] = 'POP3S'
                    elif tcp.dport == 1433 or tcp.sport == 1433:
                        details['application_proto'] = 'MSSQL'
                    elif tcp.dport == 1521 or tcp.sport == 1521:
                        details['application_proto'] = 'Oracle-DB'
                    elif tcp.dport == 3306 or tcp.sport == 3306:
                        details['application_proto'] = 'MySQL'
                    elif tcp.dport == 3389 or tcp.sport == 3389:
                        details['application_proto'] = 'RDP'
                    elif tcp.dport == 5432 or tcp.sport == 5432:
                        details['application_proto'] = 'PostgreSQL'
                    elif tcp.dport == 5900 or tcp.sport == 5900:
                        details['application_proto'] = 'VNC'
                    elif tcp.dport == 8080 or tcp.sport == 8080:
                        details['application_proto'] = 'HTTP-Proxy'
                    elif tcp.dport == 8443 or tcp.sport == 8443:
                        details['application_proto'] = 'HTTPS-Alt'
                    elif tcp.dport == 27017 or tcp.sport == 27017:
                        details['application_proto'] = 'MongoDB'
                    else:
                        # Use port-based detection for other ports
                        app_proto = self._get_protocol_by_port('TCP', tcp.dport)
                        if app_proto != 'TCP':
                            details['application_proto'] = app_proto
                
                elif UDP in packet:
                    transport_proto = 'UDP'
                    udp = packet[UDP]
                    details.update({
                        'sport': udp.sport,
                        'dport': udp.dport,
                        'transport_proto': 'UDP'
                    })
                    
                    # Check for common application protocols over UDP
                    if udp.dport == 53 or udp.sport == 53:
                        details['application_proto'] = 'DNS'
                    elif udp.dport == 67 or udp.sport == 67 or udp.dport == 68 or udp.sport == 68:
                        details['application_proto'] = 'DHCP'
                    elif udp.dport == 69 or udp.sport == 69:
                        details['application_proto'] = 'TFTP'
                    elif udp.dport == 123 or udp.sport == 123:
                        details['application_proto'] = 'NTP'
                    elif udp.dport == 161 or udp.sport == 161:
                        details['application_proto'] = 'SNMP'
                    elif udp.dport == 162 or udp.sport == 162:
                        details['application_proto'] = 'SNMP-TRAP'
                    elif udp.dport == 500 or udp.sport == 500:
                        details['application_proto'] = 'ISAKMP'
                    elif udp.dport == 514 or udp.sport == 514:
                        details['application_proto'] = 'Syslog'
                    elif udp.dport == 1701 or udp.sport == 1701:
                        details['application_proto'] = 'L2TP'
                    elif udp.dport == 4500 or udp.sport == 4500:
                        details['application_proto'] = 'IPsec-NAT-T'
                    elif udp.dport == 5353 or udp.sport == 5353:
                        details['application_proto'] = 'mDNS'
                    else:
                        # Use port-based detection for other ports
                        app_proto = self._get_protocol_by_port('UDP', udp.dport)
                        if app_proto != 'UDP':
                            details['application_proto'] = app_proto
                
                elif ICMP in packet or ICMPv6 in packet:
                    icmp = packet[ICMP] if ICMP in packet else packet[ICMPv6]
                    details.update({
                        'proto': 'ICMPv6' if ICMPv6 in packet else 'ICMP',
                        'transport_proto': 'ICMPv6' if ICMPv6 in packet else 'ICMP',
                        'application_proto': 'ICMPv6' if ICMPv6 in packet else 'ICMP'
                    })
                    
                    # Add ICMP type and code
                    if hasattr(icmp, 'type') and hasattr(icmp, 'code'):
                        details['icmp_type'] = icmp.type
                        details['icmp_code'] = icmp.code
                        
                        # Common ICMP types
                        if icmp.type == 0:
                            details['application_proto'] = 'ICMP-Echo-Reply'
                        elif icmp.type == 3:
                            details['application_proto'] = 'ICMP-Dest-Unreachable'
                        elif icmp.type == 8:
                            details['application_proto'] = 'ICMP-Echo-Request'
                        elif icmp.type == 11:
                            details['application_proto'] = 'ICMP-Time-Exceeded'
                        elif icmp.type == 30:
                            details['application_proto'] = 'ICMP-Traceroute'
                
                # Check for specific application layer protocols
                if HTTP in packet and details['application_proto'] == 'Unknown':
                    details['application_proto'] = 'HTTP'
                elif DNS in packet and details['application_proto'] == 'Unknown':
                    details['application_proto'] = 'DNS'
                elif DHCP in packet and details['application_proto'] == 'Unknown':
                    details['application_proto'] = 'DHCP'
                
                # If we have a transport protocol but no application protocol yet
                if details['application_proto'] == 'Unknown' and transport_proto:
                    if transport_proto == 'TCP' and 'sport' in details and details['sport'] != 'N/A':
                        details['application_proto'] = self._get_protocol_by_port('TCP', details['sport'])
                    elif transport_proto == 'UDP' and 'sport' in details and details['sport'] != 'N/A':
                        details['application_proto'] = self._get_protocol_by_port('UDP', details['sport'])
                
                # Set the main proto field based on application protocol if available
                if details['application_proto'] != 'Unknown':
                    details['proto'] = details['application_proto']
                elif transport_proto:
                    details['proto'] = transport_proto
            
            # Handle non-IP packets
            elif ARP in packet:
                details.update({
                    'proto': 'ARP',
                    'transport_proto': 'ARP',
                    'application_proto': 'ARP',
                    'src_ip': packet[ARP].psrc if hasattr(packet[ARP], 'psrc') else 'N/A',
                    'dst_ip': packet[ARP].pdst if hasattr(packet[ARP], 'pdst') else 'N/A'
                })
            
            # Final fallback for protocol detection
            if details['proto'] == 'Unknown' and 'application_proto' in details and details['application_proto'] != 'Unknown':
                details['proto'] = details['application_proto']
            elif details['proto'] == 'Unknown' and 'transport_proto' in details and details['transport_proto'] != 'Unknown':
                details['proto'] = details['transport_proto']
            
            return details
            
        except Exception as e:
            self.logger.error(f"Error extracting packet details: {str(e)}")
            return details
            
    def _process_packet(self, packet):
        """
        Process and analyze a captured network packet.
        
        Args:
            packet: The raw network packet to process
            
        Returns:
            dict or None: Processed packet data if successful, None if an error occurs
        """
        try:
            # Increment packet counter
            self.packets_processed += 1
            
            # Extract detailed packet information
            packet_info = self._extract_packet_details(packet)
            
            if packet_info is None:
                self.logger.warning("Skipping packet due to missing packet info")
                return None
                
            # Extract features for ML analysis
            features = self._extract_packet_features(packet)
            
            # Analyze packet for threats
            # Convert numpy array to dict if needed
            if isinstance(features, np.ndarray):
                features_dict = {
                    'src_ip': packet_info.get('src_ip', 'N/A'),
                    'dst_ip': packet_info.get('dst_ip', 'N/A'),
                    'sport': packet_info.get('sport', 0),
                    'dport': packet_info.get('dport', 0),
                    'ip_len': packet_info.get('ip_len', 0),
                    'ttl': packet_info.get('ttl', 64),
                    'features': features.tolist() if hasattr(features, 'tolist') else features
                }
                features = features_dict
            
            # Analyze packet and get threat score
            threat_score = self._analyze_packet(features)
            
            # Get the most specific protocol available
            proto = packet_info.get('proto', 'Unknown')
            if isinstance(features, dict):
                proto = features.get('app_proto', proto)
            
            # Helper function to safely convert to int with default
            def safe_int(value, default=0):
                try:
                    return int(value)
                except (ValueError, TypeError):
                    return default
            
            # Prepare packet data for storage
            packet_data = {
                'timestamp': datetime.now().isoformat(),
                'threat_score': float(threat_score) if not isinstance(threat_score, (int, float)) else float(threat_score),
                'data': features.get('features', []) if isinstance(features, dict) else (features.tolist() if hasattr(features, 'tolist') else features),
                'details': packet_info,
                'proto': proto,
                'src_ip': str(features.get('src_ip', packet_info.get('src_ip', 'N/A'))),
                'dst_ip': str(features.get('dst_ip', packet_info.get('dst_ip', 'N/A'))),
                'sport': safe_int(features.get('sport', packet_info.get('sport', 0))),
                'dport': safe_int(features.get('dport', packet_info.get('dport', 0))),
                'ip_len': safe_int(features.get('ip_len', packet_info.get('ip_len', 0))),
                'ttl': safe_int(features.get('ttl', packet_info.get('ttl', 64)))
            }
            
            # Add to packet buffer
            self.packet_buffer.append(packet_data)
            if len(self.packet_buffer) > PACKET_BUFFER_SIZE:
                self.packet_buffer.popleft()
                
            # Update threat history with the current packet data and threat score
            self._update_threat_history(packet_data, threat_score)
            
            # Update threat count if this is a potential threat
            if threat_score > 0.7:  # Threshold for threat
                self.threats_detected += 1
                # Generate security alert for high threat packets
                self._generate_alert(packet_data, threat_score)
            
            # Send update to WebSocket clients every 10 packets or if it's a threat
            if (self.packets_processed % 10 == 0 or threat_score > 0.7) and \
               self._event_loop and self._event_loop.is_running():
                
                # Send status update with current metrics
                status_update = {
                    'type': 'status_update',
                    'data': self.get_status_dict(),
                    'timestamp': datetime.now().isoformat()
                }
                
                # Send the update
                asyncio.run_coroutine_threadsafe(
                    self._broadcast_update('status_update', status_update['data']),
                    self._event_loop
                )
                
                # Log every 100 packets to avoid flooding logs
                if self.packets_processed % 100 == 0:
                    self.logger.info(f"Processed {self.packets_processed} packets")
            
            return packet_data
            
        except Exception as e:
            self.logger.error(f"Error processing packet: {str(e)}", exc_info=True)
            return None
    
    def _extract_packet_features(self, packet) -> Dict[str, Any]:
        """
        Extract relevant features from packet for analysis.
        
        Args:
            packet: The network packet to analyze
            
        Returns:
            Dict containing extracted features and protocol information
        """
        # Initialize features with default values
        features = {
            'proto': 'Unknown',
            'src_ip': 'N/A',
            'dst_ip': 'N/A',
            'sport': 0,
            'dport': 0,
            'ip_len': 0,
            'ttl': 0
        }
        
        try:
            # Common port to protocol mapping
            PORT_MAPPING = {
                # TCP ports
                21: PROTO_FTP,
                22: PROTO_SSH,
                23: 'TELNET',
                25: PROTO_SMTP,
                53: PROTO_DNS,
                80: PROTO_HTTP,
                110: 'POP3',
                143: 'IMAP',
                443: PROTO_HTTPS,
                465: 'SMTPS',
                587: PROTO_SMTP,  # Submission
                993: 'IMAPS',
                995: 'POP3S',
                1433: 'MSSQL',
                1521: 'ORACLE',
                3306: 'MYSQL',
                3389: 'RDP',
                5432: 'POSTGRESQL',
                5900: 'VNC',
                8080: 'HTTP-ALT',
                8443: 'HTTPS-ALT',
                # UDP ports
                67: 'DHCP',
                68: 'DHCP',
                69: 'TFTP',
                123: 'NTP',
                161: 'SNMP',
                162: 'SNMPTRAP',
                389: 'LDAP',
                514: 'SYSLOG',
                636: 'LDAPS',
                1812: 'RADIUS',
                1813: 'RADIUS',
                1900: 'SSDP',
                5353: PROTO_MDNS,
                10001: 'MEMCACHED'
            }

            # Handle non-IP protocols first (like ARP)
            if ARP in packet:
                features.update({
                    'proto': PROTO_ARP,
                    'src_ip': getattr(packet[ARP], 'psrc', 'N/A'),
                    'dst_ip': getattr(packet[ARP], 'pdst', 'N/A'),
                    'arp_op': getattr(packet[ARP], 'op', 0)
                })
                return self._prepare_features(features)
                
            # Handle IP-based protocols
            if IP in packet:
                ip = packet[IP]
                features.update({
                    'ip_len': ip.len,
                    'ip_proto': ip.proto,
                    'ttl': ip.ttl,
                    'src_ip': ip.src,
                    'dst_ip': ip.dst
                })
                
                # Transport layer protocols
                if TCP in packet:
                    tcp = packet[TCP]
                    sport = tcp.sport
                    dport = tcp.dport
                    features.update({
                        'proto': PROTO_TCP,
                        'sport': sport,
                        'dport': dport,
                        'tcp_flags': tcp.flags
                    })
                    
                    # Check for known TCP ports
                    if dport in PORT_MAPPING or sport in PORT_MAPPING:
                        features['app_proto'] = PORT_MAPPING.get(dport, PORT_MAPPING.get(sport, PROTO_TCP))
                    
                    # Special handling for TLS/SSL
                    if dport == 443 or sport == 443:
                        if hasattr(packet, 'haslayer') and packet.haslayer('TLS'):
                            tls_layer = packet.getlayer('TLS')
                            if hasattr(tls_layer, 'version'):
                                if '1.2' in str(tls_layer.version):
                                    features['app_proto'] = PROTO_TLS_1_2
                                elif '1.3' in str(tls_layer.version):
                                    features['app_proto'] = PROTO_TLS_1_3
                                else:
                                    features['app_proto'] = PROTO_TLS
                
                elif UDP in packet:
                    udp = packet[UDP]
                    sport = udp.sport
                    dport = udp.dport
                    features.update({
                        'proto': PROTO_UDP,
                        'sport': sport,
                        'dport': dport
                    })
                    
                    # Check for known UDP ports
                    if dport in PORT_MAPPING or sport in PORT_MAPPING:
                        features['app_proto'] = PORT_MAPPING.get(dport, PORT_MAPPING.get(sport, PROTO_UDP))
                
                # ICMP and other IP protocols
                elif ICMP in packet:
                    features.update({
                        'proto': PROTO_ICMP,
                        'icmp_type': packet[ICMP].type,
                        'icmp_code': packet[ICMP].code
                    })
                # Handle ICMPv6 if available
                elif ICMPv6 is not None and ICMPv6 in packet:
                    try:
                        features.update({
                            'proto': PROTO_ICMPV6,
                            'icmpv6_type': packet[ICMPv6].type,
                            'icmpv6_code': getattr(packet[ICMPv6], 'code', 0)
                        })
                    except Exception as e:
                        self.logger.warning(f"Error processing ICMPv6 packet: {str(e)}")
                        features['proto'] = PROTO_ICMPV6  # Still mark as ICMPv6 even if we can't get details
                # Fallback check using string-based layer name
                elif hasattr(packet, 'haslayer') and packet.haslayer('ICMPv6'):
                    try:
                        features.update({
                            'proto': PROTO_ICMPV6,
                            'icmpv6_type': packet['ICMPv6'].type,
                            'icmpv6_code': getattr(packet['ICMPv6'], 'code', 0)
                        })
                    except Exception as e:
                        self.logger.warning(f"Error processing ICMPv6 packet (fallback): {str(e)}")
                        features['proto'] = PROTO_ICMPV6  # Still mark as ICMPv6 even if we can't get details
                # Handle IGMP if available
                elif IGMP is not None and IGMP in packet:
                    try:
                        features.update({
                            'proto': PROTO_IGMP,
                            'igmp_type': packet[IGMP].type,
                            'igmp_code': getattr(packet[IGMP], 'code', 0)
                        })
                    except Exception as e:
                        self.logger.warning(f"Error processing IGMP packet: {str(e)}")
                        features['proto'] = PROTO_IGMP  # Still mark as IGMP even if we can't get details
            
            # DNS handling (can be over TCP or UDP)
            if DNS in packet:
                features['app_proto'] = PROTO_DNS
                features.update({
                    'dns_type': getattr(packet[DNS], 'type', 0),
                    'dns_code': getattr(packet[DNS], 'code', 0)
                })
            
            # If we have an application protocol, use it as the main protocol
            if 'app_proto' in features:
                features['proto'] = features['app_proto']
            
            return self._prepare_features(features)
            
        except Exception as e:
            self.logger.error(f"Error extracting packet features: {str(e)}")
            return self._prepare_features(features)

            # Handle non-IP protocols first
            if ARP in packet:
                features.update({
                    'proto': 'ARP',
                    'src_ip': packet[ARP].psrc if hasattr(packet[ARP], 'psrc') else 'N/A',
                    'dst_ip': packet[ARP].pdst if hasattr(packet[ARP], 'pdst') else 'N/A',
                    'arp_op': packet[ARP].op if hasattr(packet[ARP], 'op') else 0
                })
                return self._prepare_features(features)
                
            # Handle IP-based protocols
            if IP in packet:
                features.update({
                    'ip_len': packet[IP].len,
                    'ip_proto': packet[IP].proto,
                    'ttl': packet[IP].ttl,
                    'src_ip': packet[IP].src,
                    'dst_ip': packet[IP].dst
                })
                
                # Transport layer protocols
                if TCP in packet:
                    sport = packet[TCP].sport
                    dport = packet[TCP].dport
                    features.update({
                        'proto': 'TCP',
                        'sport': sport,
                        'dport': dport,
                        'tcp_flags': packet[TCP].flags
                    })
                    
                    # Check for known TCP ports
                    if dport in PORT_MAPPING or sport in PORT_MAPPING:
                        features['app_proto'] = PORT_MAPPING.get(dport, PORT_MAPPING.get(sport, 'TCP'))
                    
                    # Special handling for TLS/SSL
                    if dport == 443 or sport == 443:
                        if hasattr(packet, 'haslayer') and packet.haslayer('TLS'):
                            tls_layer = packet.getlayer('TLS')
                            if hasattr(tls_layer, 'version'):
                                if '1.2' in str(tls_layer.version):
                                    features['app_proto'] = 'TLSv1.2'
                                elif '1.3' in str(tls_layer.version):
                                    features['app_proto'] = 'TLSv1.3'
                                else:
                                    features['app_proto'] = 'TLS'
                        
                elif UDP in packet:
                    sport = packet[UDP].sport
                    dport = packet[UDP].dport
                    features.update({
                        'proto': 'UDP',
                        'sport': sport,
                        'dport': dport
                    })
                    
                    # Check for known UDP ports
                    if dport in PORT_MAPPING or sport in PORT_MAPPING:
                        features['app_proto'] = PORT_MAPPING.get(dport, PORT_MAPPING.get(sport, 'UDP'))
                
                # ICMP and other IP protocols
                elif ICMP in packet:
                    features.update({
                        'proto': 'ICMP',
                        'icmp_type': packet[ICMP].type,
                        'icmp_code': packet[ICMP].code
                    })
                elif ICMPv6 in packet:
                    features.update({
                        'proto': 'ICMPv6',
                        'icmpv6_type': packet[ICMPv6].type,
                        'icmpv6_code': packet[ICMPv6].code
                    })
                elif IGMP in packet:
                    features.update({
                        'proto': 'IGMP',
                        'igmp_type': packet[IGMP].type,
                        'igmp_code': packet[IGMP].code
                    })
            
            # Check for other protocols that might be present regardless of IP
            if DNS in packet:
                features.update({
                    'proto': 'DNS',
                    'dns_type': packet[DNS].type if hasattr(packet[DNS], 'type') else 0,
                    'dns_code': packet[DNS].code if hasattr(packet[DNS], 'code') else 0
                })
                
            if HTTP in packet:
                features.update({
                    'proto': 'HTTP',
                    'http_type': packet[HTTP].type if hasattr(packet[HTTP], 'type') else 0,
                    'http_code': packet[HTTP].code if hasattr(packet[HTTP], 'code') else 0
                })
            
            # Add derived features
            features['timestamp'] = datetime.now().timestamp()
            
            # Convert features to model input format
            return self._prepare_features(features)
            
        except Exception as e:
            self.logger.error(f"Error extracting packet features: {str(e)}")
            return None
    
    def _prepare_features(self, features):
        """Prepare features for ML model input"""
        try:
            # If features is a numpy array, ensure it has the right shape
            if isinstance(features, np.ndarray):
                # Ensure 2D array with shape (1, n_features)
                if len(features.shape) == 1:
                    features = features.reshape(1, -1)
                return features
                
            # Handle dictionary input
            if isinstance(features, dict):
                # Define the expected features in order
                expected_features = [
                    'ip_len', 'ttl', 'sport', 'dport',
                    'src_ip_len', 'dst_ip_len', 'tcp_flags',
                    'packet_size', 'protocol_type', 'service'
                ]
                
                # Create feature vector with default values
                feature_vector = []
                for feat in expected_features:
                    if feat in features:
                        val = features[feat]
                        # Handle FlagValue and other non-numeric types
                        if hasattr(val, 'value'):  # Handle FlagValue
                            val = int(val.value) if hasattr(val, 'value') else 0
                        # Convert non-numeric values to numeric representation
                        elif isinstance(val, str):
                            # For IP addresses, use length or hash
                            if feat in ['src_ip', 'dst_ip']:
                                val = len(val)
                            else:
                                # For other strings, use hash
                                val = hash(val) % 1000  # Limit range
                        # Ensure the value is numeric
                        try:
                            val = float(val)
                        except (ValueError, TypeError):
                            val = 0.0
                        feature_vector.append(val)
                    else:
                        # Default values for missing features
                        default_values = {
                            'ip_len': 0,
                            'ttl': 64,
                            'sport': 0,
                            'dport': 0,
                            'src_ip_len': 0,
                            'dst_ip_len': 0,
                            'tcp_flags': 0,
                            'packet_size': 0,
                            'protocol_type': 0,
                            'service': 0
                        }
                        feature_vector.append(float(default_values.get(feat, 0)))
                
                return np.array([feature_vector], dtype=np.float32)
            
        except Exception as e:
            self.logger.error(f"Error preparing features: {str(e)}")
            # Return a default feature vector on error
            return np.zeros((1, 10))  # Default to 10 features

    def _update_threat_history(self, packet_data, threat_score):
        """Update threat history with packet data and threat score"""
        try:
            # Create a copy of the packet data to avoid modifying the original
            threat_data = packet_data.copy() if isinstance(packet_data, dict) else {}
            
            # Add/update threat information
            threat_data.update({
                'threat_score': float(threat_score) if not isinstance(threat_score, (int, float)) else float(threat_score),
                'timestamp': datetime.now().isoformat(),
                'is_threat': float(threat_score) > 0.7  # Threshold can be adjusted
            })
            
            # Add to threat history for all packets to show trend
            self.threat_history.append(threat_data)
            
            # Also add to alert history if it's a high threat
            if threat_data['is_threat']:
                self.alert_history.append(threat_data)
                
                # Limit the size of threat history
                if len(self.threat_history) > 1000:  # Keep max 1000 threats in history
                    self.threat_history = self.threat_history[-1000:]
                    
                # Limit the size of alert history  
                if len(self.alert_history) > 100:  # Keep max 100 alerts
                    self.alert_history = self.alert_history[-100:]
                    
        except Exception as e:
            self.logger.error(f"Error updating threat history: {str(e)}")
    
    def _analyze_packet(self, packet_data):
        """Analyze packet data for threats using ensemble methods and rule engine"""
        if packet_data is None:
            return 0.0
            
        threat_score = 0.0
        try:
            # Import threat rules engine
            from threat_rules_engine import threat_rules_engine
            
            # Prepare features for the model
            if isinstance(packet_data, dict):
                features = self._prepare_features(packet_data)
            else:
                features = packet_data  # Assume it's already prepared
            
            # Get rule-based threat score first (deterministic)
            rule_score, matched_rules = threat_rules_engine.calculate_threat_score(packet_data)
            
            # Get ML model predictions (if available and trained)
            ml_score = 0.0
            model_predictions = {}
            
            # Only use ML if we have properly trained models (not dummy models)
            if ML_AVAILABLE and hasattr(self.model['random_forest'], 'feature_names_in_'):
                for name, model in self.model.items():
                    try:
                        # Ensure features are in the right format for prediction
                        if hasattr(features, 'reshape'):
                            features_2d = features.reshape(1, -1) if len(features.shape) == 1 else features
                        else:
                            features_2d = np.array(features).reshape(1, -1)
                        
                        # Make prediction
                        if hasattr(model, 'predict_proba'):
                            pred_proba = model.predict_proba(features_2d)
                            # Get probability of positive class (index 1)
                            model_predictions[name] = pred_proba[0][1] if len(pred_proba[0]) > 1 else pred_proba[0][0]
                        else:
                            # Fallback to predict if predict_proba not available
                            pred = model.predict(features_2d)
                            model_predictions[name] = float(pred[0])
                    except Exception as e:
                        self.logger.error(f"Error in {name} prediction: {str(e)}")
                        model_predictions[name] = 0.0
                
                # Weighted ensemble prediction (only if we have valid ML predictions)
                if any(score > 0.1 for score in model_predictions.values()):
                    weights = {
                        'random_forest': 0.6,
                        'gradient_boost': 0.4
                    }
                    
                    total_weight = 0.0
                    for name, score in model_predictions.items():
                        if name in weights:
                            # Ensure score is between 0 and 1
                            normalized_score = min(max(float(score), 0.0), 1.0)
                            ml_score += normalized_score * weights[name]
                            total_weight += weights[name]
                    
                    # Normalize by total weight in case some models failed
                    if total_weight > 0:
                        ml_score /= total_weight
            
            # Combine rule-based and ML scores
            # Rule-based gets higher weight as it's deterministic and based on security principles
            if rule_score > 0:
                threat_score = (rule_score * 0.7) + (ml_score * 0.3)
            else:
                # No rule matches, rely on ML if available
                threat_score = ml_score
            
            # Final bounds check to ensure score is between 0 and 1
            threat_score = min(max(threat_score, 0.0), 1.0)
            
            # Log high-scoring threats with rule explanations
            if threat_score > 0.7:
                explanation = threat_rules_engine.get_threat_explanation(packet_data)
                self.logger.warning(f"High threat score {threat_score:.3f}: {explanation.get('severity', 'UNKNOWN')} - {', '.join([rule['rule'] for rule in explanation.get('matched_rules', [])])}")
            
            return threat_score
            
        except Exception as e:
            self.logger.error(f"Error in packet analysis: {str(e)}")
            return 0.0
    
    def _update_models(self):
        """Update models with recent data"""
        try:
            # Get recent data for retraining
            recent_data = list(self.packet_buffer)[-1000:]
            X_update = np.array([p['features'] for p in recent_data])
            y_update = np.array([p['threat_score'] > 0.7 for p in recent_data])
            
            # Update each model
            for name, model in self.model.items():
                try:
                    # Partial fit if available, otherwise full retrain
                    if hasattr(model, 'partial_fit'):
                        model.partial_fit(X_update, y_update)
                    else:
                        model.fit(X_update, y_update)
                    
                    # Save updated model
                    joblib.dump(model, f'models/{name}_model.joblib')
                    self.logger.info(f"Updated {name} model")
                    
                except Exception as e:
                    self.logger.error(f"Error updating {name} model: {str(e)}")
            
            async def _broadcast_update(self, update_type, data):
                """Send WebSocket update to all connected clients"""
                if not self.ws_clients:
                    return
                try:
                    if self._event_loop and self._event_loop.is_running():
                        asyncio.run_coroutine_threadsafe(
                            self._broadcast_update('status_update', self.get_status_dict()),
                            self._event_loop
                        )
                except Exception as e:
                    self.logger.error(f"Error sending status update: {str(e)}")
                    
        except Exception as e:
            self.logger.error(f"Error in model update: {str(e)}")
    
    def _generate_alert(self, packet_data, threat_score):
        """Generate security alert for threatening packet"""
        alert = {
            'timestamp': datetime.now(),
            'threat_score': threat_score,
            'packet_data': packet_data,
        }
        self.alert_history.append(alert)
        self.logger.warning(f"Security Alert: Threat score {threat_score}")
    
    def get_status(self):
        """Get current monitoring status and metrics"""
        return {
            'is_monitoring': self.is_monitoring,
            'packets_processed': self.packets_processed,
            'threats_detected': self.threats_detected,
            'uptime': str(datetime.now() - self.start_time) if self.start_time else "Not started",
            'recent_alerts': list(self.alert_history)
        }
    
    def get_packet_history(self) -> List[Dict[str, Any]]:
        """
        Get recent packet history with protocol information.
        
        Returns:
            List of dictionaries containing packet information with consistent formatting
        """
        history = []
        for packet in self.packet_buffer:
            try:
                # Create a copy to avoid modifying the original
                pkt = dict(packet)
                
                # Ensure protocol information is included
                if 'proto' not in pkt:
                    pkt['proto'] = pkt.get('details', {}).get('proto', 'Unknown')
                
                # Ensure numeric fields are properly converted
                for field in ['sport', 'dport', 'ip_len', 'ttl', 'threat_score']:
                    if field in pkt and pkt[field] is not None:
                        if isinstance(pkt[field], str) and pkt[field].isdigit():
                            pkt[field] = int(pkt[field])
                        elif isinstance(pkt[field], (int, float)):
                            # Already a number, ensure it's the right type
                            if field in ['sport', 'dport', 'ip_len', 'ttl']:
                                pkt[field] = int(pkt[field])
                
                # Ensure required fields exist with defaults
                pkt.setdefault('src_ip', 'N/A')
                pkt.setdefault('dst_ip', 'N/A')
                pkt.setdefault('sport', 0)
                pkt.setdefault('dport', 0)
                pkt.setdefault('ip_len', 0)
                pkt.setdefault('ttl', 0)
                pkt.setdefault('threat_score', 0.0)
                
                history.append(pkt)
                
            except Exception as e:
                self.logger.error(f"Error formatting packet for history: {str(e)}")
                continue
                
        return history
    
    def get_threat_analysis(self):
        """Get threat analysis summary"""
        # Convert datetime objects to strings for JSON serialization
        recent_alerts = []
        for alert in list(self.alert_history):
            alert_copy = alert.copy()
            if isinstance(alert_copy.get('timestamp'), datetime):
                alert_copy['timestamp'] = alert_copy['timestamp'].isoformat()
            recent_alerts.append(alert_copy)
        
        threat_history = []
        for threat in list(self.threat_history):
            threat_copy = threat.copy()
            if isinstance(threat_copy.get('timestamp'), datetime):
                threat_copy['timestamp'] = threat_copy['timestamp'].isoformat()
            threat_history.append(threat_copy)
        
        return {
            'total_threats': self.threats_detected,
            'threat_history': threat_history,
            'recent_alerts': recent_alerts
        }

# Singleton instance
backend = NetworkSecurityBackend()

# Start monitoring if this script is run directly
if __name__ == "__main__":
    import sys
    
    # Get network interface from command line or use default
    interface = sys.argv[1] if len(sys.argv) > 1 else None
    
    try:
        print("Starting network monitoring...")
        print("Press Ctrl+C to stop")
        
        # Start monitoring
        if backend.start_monitoring(interface):
            # Keep the main thread alive
            while backend.is_monitoring:
                try:
                    time.sleep(1)
                except KeyboardInterrupt:
                    print("\nStopping monitoring...")
                    backend.stop_monitoring()
                    break
    except Exception as e:
        print(f"Error: {str(e)}")
        backend.stop_monitoring()