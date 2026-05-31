import unittest
from src.agent.eventscanner import EventScanner
import subprocess
import time

class test_eventscanner(unittest.TestCase):
    def setUp(self):
        self.scanner = EventScanner()
        self.scanner.scanner()

    def test(self):
        # test dns
        target_domain = "haveyoucheckedyourbutthole.com"
        subprocess.run(["ping", target_domain])
        output = self.scanner.get_backlog()
        self.assertIsNotNone(output, "Eventscanner hat keine Events überliefert in output 1")
        
        # [{event_type:"DNS",...},{},{},{},{},{},{}]
        dns_success = False
        for event in output:
            event_type = event.get("event_type")
            event_data = str(event.get("event_data"))

            if event_type == "DNS-Client" and "haveyoucheckedyourbutthole.com" in event_data:
                print("hello")
                dns_success = True
        self.assertTrue(dns_success, "DNS Anfrage konnte nicht gefunden werden")
            

if __name__ == "__main__" :
    unittest.main()
    
