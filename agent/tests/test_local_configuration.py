import asyncio
import copy
import json
from pathlib import Path
import queue
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from test_configuration import main
from credentials import hash_password, verify_password
from journal import EventJournal


class LocalConfigurationTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.path=Path(self.temp.name)/'config.json'
        self.agent=main.Agent.__new__(main.Agent)
        self.agent.path=self.path;self.agent.cfg={'id':'00000000-0000-4000-8000-000000000001','name':'Initial','token':'local-test-token','local_password':'existing-legacy-password','controller_url':'https://old.example','administrative':{},'max_calls':4}
        self.agent.config_lock=threading.RLock();self.agent.calls={};self.agent.adoption_state='unconfigured';self.agent.connection_generation=0;self.agent.remote=None;self.agent.inbox=queue.Queue();self.agent.journal=EventJournal();self.agent.poll_now=threading.Event();self.agent.controller_connected=False;self.agent.wss_connected=False
        self.agent.persist_config()
    def tearDown(self):self.temp.cleanup()

    def test_controller_http_never_resubmits_credentials_on_redirect(self):
        self.agent.cfg.update(ca_file='trusted.pem', enrollment_secret='synthetic')
        with patch.object(main.requests, 'request', return_value=Mock(status_code=307)) as send:
            with self.assertRaises(main.requests.RequestException):
                self.agent.api('POST', 'heartbeat', json={'telemetry': {}})
            self.assertIs(send.call_args.kwargs['allow_redirects'], False)
            self.assertEqual(send.call_args.kwargs['verify'], 'trusted.pem')
        with patch.object(main.requests, 'get', return_value=Mock(status_code=401)) as status, \
                patch.object(main.requests, 'post', return_value=Mock(status_code=308)) as present:
            with self.assertRaises(main.requests.RequestException):
                self.agent.enrollment()
            for send in (status, present):
                self.assertIs(send.call_args.kwargs['allow_redirects'], False)

    def test_closed_wss_stops_reporting_connected_even_after_graceful_close(self):
        agent = self.agent
        agent.cfg.update(wss_url='wss://controller.example/ws', ca_file=None)
        agent.adoption_state = 'adopted'
        agent.running = True
        class Closing:
            async def __aenter__(self):
                return self
            async def __aexit__(self, *args):
                agent.running = False
            def __aiter__(self):
                return self
            async def __anext__(self):
                raise StopAsyncIteration
        with patch.object(agent, 'websocket_connector', return_value=Mock(return_value=Closing())):
            asyncio.run(asyncio.wait_for(agent.wss(), 3))
        self.assertFalse(agent.wss_connected)

    def test_invalid_update_does_not_remove_existing_password_or_overwrite_configuration(self):
        before=copy.deepcopy(self.agent.cfg);disk=self.path.read_bytes()
        with self.assertRaises(ValueError):self.agent.update_local({'local_password':'NewIndividualPassword123','max_calls':0})
        self.assertEqual(self.agent.cfg,before);self.assertEqual(self.path.read_bytes(),disk)
        self.agent.update_local({'local_password':'NewIndividualPassword123'})
        self.assertNotIn('local_password',self.agent.cfg)
        self.assertTrue(verify_password('NewIndividualPassword123',self.agent.cfg))
        self.assertNotIn('NewIndividualPassword123',self.path.read_text())

    def test_invalid_url_does_not_replace_existing_ca(self):
        directory=Path(self.temp.name);cert=directory/'new.crt';key=directory/'new.key'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=Temporary-Unit-Test'],check=True,capture_output=True)
        tls=directory/'tls';tls.mkdir();existing=tls/'controller-ca.crt';existing.write_text('existing-public-ca')
        self.agent.cfg['ca_file']=str(existing);self.agent.persist_config();before=self.path.read_bytes()
        with self.assertRaises(ValueError):self.agent.update_local({'controller_ca':cert.read_text(),'controller_url':'http://unsafe.example'})
        self.assertEqual(existing.read_text(),'existing-public-ca');self.assertEqual(self.path.read_bytes(),before)

    def test_blank_coordinates_can_clear_values_and_invalid_coordinates_do_not_persist(self):
        self.agent.update_local({'administrative':{'latitude':'','longitude':'','site':'Prepared'}})
        self.assertIsNone(self.agent.cfg['administrative']['latitude']);self.assertIsNone(self.agent.cfg['administrative']['longitude'])
        before=self.path.read_bytes()
        with self.assertRaises(ValueError):self.agent.update_local({'administrative':{'latitude':'91'}})
        self.assertEqual(self.path.read_bytes(),before)
