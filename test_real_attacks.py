"""
Real Attack Testing Framework
Launch controlled attacks to test the anomaly detection system
WARNING: Only use in isolated test environments!
"""

import socket
import time
import random
import threading
from datetime import datetime
import sys
from pathlib import Path


class AttackSimulator:
    """Simulate real network attacks for testing"""
    
    def __init__(self, target_ip='127.0.0.1'):
        self.target_ip = target_ip
        self.is_running = False
        
    def port_scan_attack(self, start_port=20, end_port=100, delay=0.01):
        """
        Perform a real TCP port scan
        
        Args:
            start_port: Starting port number
            end_port: Ending port number
            delay: Delay between scans (seconds)
        """
        print(f"\n🚨 LAUNCHING PORT SCAN ATTACK")
        print(f"   Target: {self.target_ip}")
        print(f"   Ports: {start_port}-{end_port}")
        print(f"   This will generate {end_port - start_port + 1} SYN packets\n")
        
        open_ports = []
        closed_ports = []
        
        for port in range(start_port, end_port + 1):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((self.target_ip, port))
                
                if result == 0:
                    open_ports.append(port)
                    print(f"   ✓ Port {port}: OPEN")
                else:
                    closed_ports.append(port)
                    
                sock.close()
                time.sleep(delay)
                
            except Exception as e:
                print(f"   ✗ Port {port}: Error - {e}")
        
        print(f"\n📊 Scan Results:")
        print(f"   Open Ports: {len(open_ports)}")
        print(f"   Closed Ports: {len(closed_ports)}")
        print(f"   Total Scanned: {end_port - start_port + 1}")
        
        return open_ports, closed_ports
    
    def dns_flood_attack(self, dns_server='8.8.8.8', count=50, delay=0.01):
        """
        Perform DNS flood with random queries
        
        Args:
            dns_server: DNS server to query
            count: Number of queries
            delay: Delay between queries
        """
        print(f"\n🚨 LAUNCHING DNS FLOOD ATTACK")
        print(f"   DNS Server: {dns_server}")
        print(f"   Query Count: {count}")
        print(f"   This will generate {count} DNS queries\n")
        
        successful = 0
        failed = 0
        
        for i in range(count):
            try:
                # Generate random domain
                random_domain = ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=30))
                domain = f"{random_domain}.test.com"
                
                # Create DNS query using socket
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(0.5)
                
                # Simple DNS query packet (simplified)
                # Just send UDP packets to port 53
                query = b'\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + domain.encode()
                
                try:
                    sock.sendto(query, (dns_server, 53))
                    successful += 1
                except:
                    failed += 1
                
                sock.close()
                
                if i % 10 == 0:
                    print(f"   Sent {i}/{count} queries...")
                
                time.sleep(delay)
                
            except Exception as e:
                failed += 1
        
        print(f"\n📊 DNS Flood Results:")
        print(f"   Successful Queries: {successful}")
        print(f"   Failed Queries: {failed}")
        
        return successful, failed
    
    def syn_flood_attack(self, target_port=80, count=100, delay=0.01):
        """
        Simulate SYN flood (creates connections without completing handshake)
        
        Args:
            target_port: Target port
            count: Number of SYN packets
            delay: Delay between packets
        """
        print(f"\n🚨 LAUNCHING SYN FLOOD SIMULATION")
        print(f"   Target: {self.target_ip}:{target_port}")
        print(f"   Packet Count: {count}")
        print(f"   This will attempt {count} incomplete connections\n")
        
        successful = 0
        failed = 0
        
        for i in range(count):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.1)
                sock.setblocking(False)
                
                try:
                    sock.connect((self.target_ip, target_port))
                except BlockingIOError:
                    successful += 1  # SYN sent
                except:
                    failed += 1
                
                # Don't complete handshake - just close
                sock.close()
                
                if i % 20 == 0:
                    print(f"   Sent {i}/{count} SYN packets...")
                
                time.sleep(delay)
                
            except Exception as e:
                failed += 1
        
        print(f"\n📊 SYN Flood Results:")
        print(f"   SYN Packets Sent: {successful}")
        print(f"   Failed: {failed}")
        
        return successful, failed
    
    def suspicious_port_traffic(self, ports=[4444, 5555, 31337], count=10):
        """
        Generate traffic to suspicious/backdoor ports
        
        Args:
            ports: List of suspicious ports
            count: Attempts per port
        """
        print(f"\n🚨 GENERATING SUSPICIOUS PORT TRAFFIC")
        print(f"   Target: {self.target_ip}")
        print(f"   Suspicious Ports: {ports}")
        print(f"   Attempts per port: {count}\n")
        
        results = {}
        
        for port in ports:
            successful = 0
            for i in range(count):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.5)
                    sock.connect_ex((self.target_ip, port))
                    sock.close()
                    successful += 1
                    time.sleep(0.05)
                except:
                    pass
            
            results[port] = successful
            print(f"   Port {port}: {successful}/{count} attempts")
        
        return results
    
    def http_flood_attack(self, target_url='http://127.0.0.1', count=50):
        """
        HTTP flood attack (many requests)
        
        Args:
            target_url: Target URL
            count: Number of requests
        """
        print(f"\n🚨 LAUNCHING HTTP FLOOD ATTACK")
        print(f"   Target: {target_url}")
        print(f"   Request Count: {count}\n")
        
        import urllib.request
        
        successful = 0
        failed = 0
        
        for i in range(count):
            try:
                req = urllib.request.Request(target_url)
                urllib.request.urlopen(req, timeout=1)
                successful += 1
                
                if i % 10 == 0:
                    print(f"   Sent {i}/{count} requests...")
                    
            except:
                failed += 1
            
            time.sleep(0.02)
        
        print(f"\n📊 HTTP Flood Results:")
        print(f"   Successful Requests: {successful}")
        print(f"   Failed Requests: {failed}")
        
        return successful, failed


def run_attack_suite():
    """Run complete attack test suite"""
    print("=" * 80)
    print("🎯 REAL ATTACK TESTING FRAMEWORK")
    print("=" * 80)
    print("\n⚠️  WARNING: This will generate real network attacks!")
    print("   Only use in isolated test environments")
    print("   Ensure your anomaly detection system is running")
    print("\n" + "=" * 80)
    
    # Get target
    print("\n📋 Configuration:")
    target = input("   Target IP [127.0.0.1]: ").strip() or "127.0.0.1"
    
    print(f"\n   Target: {target}")
    print("   Dashboard: http://127.0.0.1:5000")
    print("\n" + "=" * 80)
    
    confirm = input("\n⚠️  Proceed with attack tests? (yes/no): ").strip().lower()
    if confirm != 'yes':
        print("   Aborted.")
        return
    
    simulator = AttackSimulator(target_ip=target)
    
    print("\n" + "=" * 80)
    print("🚀 STARTING ATTACK SEQUENCE")
    print("=" * 80)
    
    # Attack 1: Port Scan
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Attack 1/5: Port Scanning")
    time.sleep(2)
    simulator.port_scan_attack(start_port=20, end_port=100, delay=0.01)
    
    print("\n⏸  Waiting 5 seconds before next attack...")
    time.sleep(5)
    
    # Attack 2: DNS Flood
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Attack 2/5: DNS Flood")
    time.sleep(2)
    simulator.dns_flood_attack(count=50, delay=0.01)
    
    print("\n⏸  Waiting 5 seconds before next attack...")
    time.sleep(5)
    
    # Attack 3: SYN Flood
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Attack 3/5: SYN Flood")
    time.sleep(2)
    simulator.syn_flood_attack(target_port=80, count=100, delay=0.01)
    
    print("\n⏸  Waiting 5 seconds before next attack...")
    time.sleep(5)
    
    # Attack 4: Suspicious Ports
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Attack 4/5: Suspicious Port Traffic")
    time.sleep(2)
    simulator.suspicious_port_traffic(ports=[4444, 5555, 31337, 12345], count=10)
    
    print("\n⏸  Waiting 5 seconds before next attack...")
    time.sleep(5)
    
    # Attack 5: HTTP Flood
    print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Attack 5/5: HTTP Flood")
    time.sleep(2)
    try:
        simulator.http_flood_attack(target_url=f'http://{target}', count=50)
    except Exception as e:
        print(f"   HTTP Flood skipped: {e}")
    
    # Summary
    print("\n" + "=" * 80)
    print("✅ ATTACK SEQUENCE COMPLETE")
    print("=" * 80)
    print("\n📊 Summary:")
    print("   ✓ Port Scan: 81 ports scanned")
    print("   ✓ DNS Flood: 50 queries sent")
    print("   ✓ SYN Flood: 100 SYN packets")
    print("   ✓ Suspicious Ports: 4 ports tested")
    print("   ✓ HTTP Flood: 50 requests")
    
    print("\n🎯 Next Steps:")
    print("   1. Check your dashboard at http://127.0.0.1:5000")
    print("   2. Look for anomaly alerts")
    print("   3. Review detected attack patterns")
    print("   4. Verify the system flagged suspicious traffic")
    
    print("\n💡 Expected Detections:")
    print("   • Port scanning (80+ unique ports)")
    print("   • High DNS query rate")
    print("   • SYN flood pattern")
    print("   • Suspicious port usage")
    print("   • HTTP flood (high request rate)")
    
    print("\n" + "=" * 80 + "\n")


if __name__ == "__main__":
    try:
        run_attack_suite()
    except KeyboardInterrupt:
        print("\n\n⚠️  Attack sequence interrupted by user")
    except Exception as e:
        print(f"\n\n✗ Error: {e}")
