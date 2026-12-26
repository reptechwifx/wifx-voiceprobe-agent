import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
import uuid
from unittest.mock import Mock, patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from remote_update import RemoteUpdate
spec=importlib.util.spec_from_file_location('remote_manager_test',Path(__file__).resolve().parents[1]/'installer/manage.py');manage=importlib.util.module_from_spec(spec);spec.loader.exec_module(manage)


class TypedHandoffTest(unittest.TestCase):
    def setUp(self):
        self.folder=tempfile.TemporaryDirectory();self.root=Path(self.folder.name);self.remote=RemoteUpdate(self.root)
        self.action={'kind':'UPDATE_AGENT','id':str(uuid.uuid4()),'target_version':'0.9-008'}
    def tearDown(self):self.folder.cleanup()

    def test_not_provisioned_means_no_handoff_and_no_shell(self):
        self.assertFalse(self.remote.capability()['enabled'])
        with self.assertRaises(ValueError):self.remote.request(self.action)
        self.assertFalse((self.root/'.remote-update-request.json').exists())

    def test_request_accepts_only_typed_id_and_version_and_is_idempotent(self):
        with patch.object(self.remote,'capability',return_value={'enabled':True}),patch.object(self.remote,'result',return_value=None):
            for body in [self.action|{'command':'touch /tmp/unsafe'}, self.action|{'source':'https://other.invalid'},self.action|{'kind':'SHELL'},self.action|{'target_version':'latest'},self.action|{'id':'../../path'}]:
                with self.subTest(body=list(body)),self.assertRaises((ValueError,TypeError)):
                    self.remote.request(body)
            self.remote.request(self.action);first=(self.root/'.remote-update-request.json').read_bytes();self.remote.request(self.action)
            self.assertEqual(first,(self.root/'.remote-update-request.json').read_bytes())
            self.assertEqual(0o600,(self.root/'.remote-update-request.json').stat().st_mode&0o777)
            with self.assertRaises(ValueError):self.remote.request(self.action|{'id':str(uuid.uuid4())})

    def test_symbolic_results_and_writable_or_unprivileged_markers_are_not_trusted(self):
        marker=self.root/'.remote-update-enabled.json';marker.write_text('{"protocol":1,"backend":"native"}');marker.chmod(0o666)
        self.assertFalse(self.remote.capability()['enabled']);marker.unlink()
        target=self.root/'foreign';target.write_text('{"protocol":1,"backend":"native"}');marker.symlink_to(target)
        self.assertFalse(self.remote.capability()['enabled'])


class OfficialUpdaterRelayTest(unittest.TestCase):
    def setUp(self):
        self.folder=tempfile.TemporaryDirectory();self.root=Path(self.folder.name);self.manager=manage.Manager.__new__(manage.Manager)
        self.manager.code=self.root/'management';self.manager.code.mkdir();self.manager.data=self.root/'data';self.manager.data.mkdir();self.manager.stage='Préparation';self.manager.args=types.SimpleNamespace()
        self.manager.recover=Mock();self.manager.update=Mock(return_value='VERIFIED_SUCCESS');self.manager.read_status=Mock(return_value={'version':'0.9-008'})
        self.request={'kind':'UPDATE_AGENT','id':str(uuid.uuid4()),'target_version':'0.9-008','created_at':time.time(),'expires':time.time()+300}
    def tearDown(self):self.folder.cleanup()
    def save(self,body=None):manage.atomic(self.manager.data/'.remote-update-request.json',body or self.request)

    def test_official_updater_is_the_only_action_and_replay_does_not_reinstall(self):
        self.save();self.assertEqual('VERIFIED_SUCCESS',self.manager.remote_apply());self.manager.update.assert_called_once();self.assertEqual('0.9-008',self.manager.args.requested_version)
        result=json.loads((self.manager.data/'.remote-update-result.json').read_text());self.assertEqual('updater_verified',result['state']);self.assertEqual('0.9-008',result['installed_version'])
        self.save();self.assertEqual('STATUS_OK',self.manager.remote_apply());self.manager.update.assert_called_once()
        with patch('subprocess.run',side_effect=AssertionError('No generic command execution')):
            self.save(self.request|{'command':'anything'})
            with self.assertRaises(manage.Failure):self.manager.remote_apply()
        self.manager.update.assert_called_once()

    def test_invalid_request_never_starts_updater_and_failed_verification_never_succeeds(self):
        for change in [{'expires':0},{'target_version':'../../bin/sh'},{'kind':'RUN'}]:
            self.save(self.request|change)
            with self.assertRaises(manage.Failure):self.manager.remote_apply()
            self.manager.update.assert_not_called()
        self.request['id']=str(uuid.uuid4())
        self.save();self.manager.read_status.return_value={'version':'0.9-007'}
        with self.assertRaises(manage.Failure):self.manager.remote_apply()
        self.assertEqual('failed',json.loads((self.manager.data/'.remote-update-result.json').read_text())['state'])

    def test_docker_relay_has_a_fixed_updater_command_and_no_agent_healthcheck(self):
        self.manager.settings={'release':{'version':'0.9-008','docker':{'image_ids':['sha256:fixture']}}}
        self.manager.cfg=self.manager.data/'config.json';self.manager.cfg.write_text('{}')
        self.manager.settings_path=self.manager.code/'management.json';self.manager.settings_path.write_text('{}')
        self.manager.args=types.SimpleNamespace(backend='docker',instance='lab008',data_root=str(self.root))
        engine=Mock();engine.call.side_effect=[None,{'Id':'b'*64},{}]
        self.manager.backend=types.SimpleNamespace(engine=engine,capture=lambda:{'local_image_id':'sha256:fixture'})
        real_stat=Path.stat
        def root_stat(path,*args,**kwargs):
            value=real_stat(path,*args,**kwargs)
            return types.SimpleNamespace(st_uid=0,st_mode=value.st_mode)
        with patch.object(Path,'stat',root_stat):
            self.assertEqual('STATUS_OK',self.manager.remote_enable())
        config=engine.call.call_args_list[1].args[2]
        self.assertEqual({'Test':['NONE']},config['Healthcheck'])
        self.assertEqual(['python3'],config['Entrypoint'])
        self.assertEqual('remote-watch',config['Cmd'][1])
        self.assertNotIn('sh',config['Entrypoint'])
        self.assertEqual('voiceprobe-agent-remote-updater',config['Labels']['net.wifx.project'])
        self.assertTrue(config['HostConfig']['ReadonlyRootfs'])
        self.assertEqual(['ALL'],config['HostConfig']['CapDrop'])
        self.assertEqual({'CHOWN','DAC_OVERRIDE','FOWNER'},set(config['HostConfig']['CapAdd']))
        self.assertIn('/var/lib/voiceprobe',config['HostConfig']['Tmpfs'])
        self.assertIn('TMPDIR='+str(self.manager.code),config['Env'])

    def test_resume_uses_root_journal_and_preserves_same_operation(self):
        self.save();self.manager.remote_result(self.request,'running');self.save(self.request|{'expires':time.time()-1000})
        self.assertEqual('VERIFIED_SUCCESS',self.manager.remote_apply());self.manager.recover.assert_called_once();self.manager.update.assert_called_once()


class WorkerReplacement(unittest.TestCase):
    """A model of the two managed workers, without a Docker socket."""
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        self.old='1'*64
        self.new='2'*64
        self.previous='sha256:'+'a'*64
        self.active='sha256:'+'b'*64
        self.manager=manage.Manager.__new__(manage.Manager)
        self.manager.code=root
        self.manager.settings_path=root/'management.json'
        self.manager.settings={'previous':{'backend':{'local_image_id':self.previous},
                                           'release':{'docker':{'image_ids':[self.previous]}}},
                               'release':{'docker':{'image_ids':[self.active]}}}
        manage.atomic(self.manager.settings_path,self.manager.settings)
        self.manager.args=types.SimpleNamespace(backend='docker',instance='lab',data_root=str(root))
        self.manager.backend=types.SimpleNamespace(engine=self,inspect=lambda:{'Image':self.active,'State':{'Running':True}})
        self.items={};self.events=[];self.fail_rename=False
        self.worker=manage.DockerWorker(self.manager,True)
        self.populate()

    def populate(self):
        w=self.worker
        self.items={w.name:{'Id':self.old,'Image':self.previous,'State':{'Running':True},
                     'Config':{'User':'0:0','Cmd':w.command+([] if w.remote else ['--at','15:30']),
                               'Labels':dict(w.labels),'Entrypoint':['python3']},
                     'HostConfig':{'NetworkMode':'host','Binds':list(w.binds)}}}

    def call(self,verb,path,config=None):
        ref,_,action=path[len('/containers/'):].partition('/')
        if verb=='POST' and ref.startswith('create?name='):
            name=ref.split('=')[1]
            self.assertNotIn(name,self.items)
            self.assertEqual(self.active,config['Image'])
            self.items[name]={'Id':self.new,'Image':self.active,'Config':config,'State':{'Running':False},
                              'HostConfig':config['HostConfig']}
            self.events.append('create')
            return {'Id':self.new}
        cid=ref.split('?')[0]
        name=next((n for n,item in self.items.items() if item['Id']==cid),cid)
        item=self.items.get(name)
        if verb=='GET':
            self.assertEqual('json',action)
            return item
        self.assertIsNotNone(item)
        if verb=='DELETE':
            self.assertEqual(self.old+'?v=false&force=false',ref)
            self.assertFalse(item['State']['Running'])
            self.events.append('delete-old')
            del self.items[name]
        elif action.startswith('rename?name='):
            if self.fail_rename and cid==self.new:raise manage.Failure('rename')
            destination=action.split('=')[1]
            self.assertNotIn(destination,self.items)
            self.items[destination]=self.items.pop(name)
            self.events.append('rename')
        elif action=='stop?t=30':
            self.assertEqual(self.old,cid)
            self.assertTrue(self.items[self.worker.name]['State']['Running'])
            self.assertEqual(self.new,self.items[self.worker.name]['Id'])
            item['State']['Running']=False
            self.events.append('stop-old')
        elif action=='start':
            self.assertEqual(self.new,cid)
            item['State']['Running']=True
            self.events.append('start-new')
        else:self.fail(path)
        return {}

    def test_new_worker_must_be_live_before_handover_and_replay_is_idempotent(self):
        self.manager.refresh_workers()
        self.assertEqual(['create','start-new'],self.events)
        self.worker.take_over(self.old)
        self.worker.take_over(self.old)
        self.manager.refresh_workers()
        self.assertEqual(['create','start-new','rename','rename','stop-old','delete-old'],self.events)
        self.assertEqual(self.active,self.items[self.worker.name]['Image'])

    def test_refuse_foreign_or_extra_mounts_and_unknown_previous_digest(self):
        for change in ('instance','bind','command','image','inactive','extra-capability'):
            self.populate()
            item=self.items[self.worker.name]
            if change=='instance':item['Config']['Labels']['net.wifx.instance']='elsewhere'
            if change=='bind':item['HostConfig']['Binds'].append('/other:/other:ro')
            if change=='command':item['Config']['Cmd']=['different']
            if change=='image':item['Image']='unknown'
            if change=='inactive':item['State']['Running']=False
            if change=='extra-capability':item['HostConfig']['CapAdd']=['SYS_ADMIN']
            self.manager.refresh_workers()
            self.assertFalse(self.events)

    def test_rename_failure_leaves_original_running_then_resumes(self):
        self.manager.refresh_workers()
        self.fail_rename=True
        with self.assertRaisesRegex(manage.Failure,'rename'):self.worker.take_over(self.old)
        self.assertTrue(self.items[self.worker.name]['State']['Running'])
        self.assertEqual(self.old,self.items[self.worker.name]['Id'])
        self.assertNotIn('stop-old',self.events)
        self.fail_rename=False
        self.worker.take_over(self.old)
        self.assertEqual(self.new,self.items[self.worker.name]['Id'])

    def test_scheduler_keeps_utc_slot_and_last_execution_day(self):
        self.worker=manage.DockerWorker(self.manager,False)
        self.populate()
        self.items[self.worker.name]['HostConfig']['Binds'].append(self.worker.root+':/var/lib/voiceprobe:rw')
        path=self.manager.code/'schedule.json'
        plan={'enabled':True,'at_utc':'15:30','last_day':'2026-12-26'}
        manage.atomic(path,plan)
        self.manager.refresh_workers()
        self.worker.take_over(self.old)
        self.assertEqual(plan,manage.private_json(path))
        self.assertEqual(['--at','15:30'],self.items[self.worker.name]['Config']['Cmd'][-2:])

    def test_no_stop_when_replacement_does_not_match_the_signed_target(self):
        self.manager.refresh_workers()
        self.items[self.worker.name+'-next']['Image']='different'
        with self.assertRaises(manage.Failure):self.worker.take_over(self.old)
        self.assertEqual(['create','start-new'],self.events)


if __name__=='__main__':unittest.main()
