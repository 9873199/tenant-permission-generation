import threading
from unittest import mock
import pytest
from django.contrib.auth import get_user_model
from django.db import transaction
from guardian.cache import InMemoryPermissionCacheGenerationPolicy, PermissionCacheStore, make_cache_key
from guardian.conf import settings
from guardian.core import ObjectPermissionChecker
from guardian.shortcuts import assign_perm, remove_perm
from guardian.testapp.models import Post

@pytest.fixture
def policy():
 p=InMemoryPermissionCacheGenerationPolicy()
 with mock.patch.object(settings,'PERMISSION_CACHE_GENERATION',p),mock.patch.object(settings,'PERMISSION_CACHE_INVALIDATOR',None):yield p

@pytest.mark.django_db(transaction=True,databases=['default','tenant'])
def test_two_database_same_ids_are_separate(policy):
 User=get_user_model()
 for alias in ['default','tenant']:
  User.objects.using(alias).create(pk=8100,username='separate-'+alias,is_active=True)
  Post.objects.using(alias).create(pk=9100,title='item-'+alias)
 u=User.objects.using('default').get(pk=8100);a=Post.objects.using('default').get(pk=9100);b=Post.objects.using('tenant').get(pk=9100)
 assign_perm('change_post',u,a);c=ObjectPermissionChecker(u)
 assert c.has_perm('change_post',a);assert not c.has_perm('change_post',b)
 c.prefetch_perms([a,b]);assert c.has_perm('change_post',a);assert not c.has_perm('change_post',b)

@pytest.mark.django_db(transaction=True)
def test_committed_revoke_and_rollback_have_distinct_generations(policy):
 u=get_user_model().objects.create(username='revoke-local',is_active=True);p=Post.objects.create(title='revoke')
 assign_perm('change_post',u,p);c=ObjectPermissionChecker(u);assert c.has_perm('change_post',p);before=policy.get_generation('default')
 with pytest.raises(RuntimeError):
  with transaction.atomic():remove_perm('change_post',u,p);raise RuntimeError('rollback fixture')
 assert policy.get_generation('default')==before;assert c.has_perm('change_post',p)
 with transaction.atomic():remove_perm('change_post',u,p)
 assert policy.get_generation('default')>before;assert not c.has_perm('change_post',p)

@pytest.mark.django_db(transaction=True)
def test_prefetch_publish_race_cannot_erase_new_generation(policy):
 u=get_user_model().objects.create(username='publish-race-local',is_active=True);p=Post.objects.create(title='publish race')
 started=threading.Event();release=threading.Event();old_generation=policy.get_generation('default')
 class PausedStore(PermissionCacheStore):
  def publish(self,alias,generation,entries):
   if threading.current_thread().name=='old-prefetch':
    started.set();assert release.wait(10)
   return super().publish(alias,generation,entries)
 store=PausedStore();u._guardian_perms_cache=store;old_checker=ObjectPermissionChecker(u);new_checker=ObjectPermissionChecker(u);failures=[]
 # The pause is only a scheduling hook between the product's generation check
 # and its real store update. No generated cache values are altered.
 def old_publish():
  try:old_checker._publish_prefetch_entries(store,'default',old_generation,old_entries)
  except BaseException as e:failures.append(type(e).__name__)
 old_entries=old_checker._query_all_perms('default',old_generation)
 thread=threading.Thread(target=old_publish,name='old-prefetch');thread.start()
 assert started.wait(10)
 try:
  assign_perm('change_post',u,p)
  with mock.patch.object(settings,'AUTO_PREFETCH',True):
   assert new_checker.has_perm('change_post',p),'positive control before delayed old publication'
   current_generation=policy.get_generation('default');fresh_key=new_checker.get_local_cache_key(p)
   assert fresh_key in store
   release.set();thread.join(10);assert not thread.is_alive();assert failures==[]
   allowed_after=new_checker.has_perm('change_post',p)
   print('permission_allowed_before=True; permission_allowed_after='+str(allowed_after)+'; current_key_present='+str(fresh_key in store),flush=True)
   assert fresh_key in store,'late old generation erased the newer permission entry'
   assert new_checker.has_perm('change_post',p)
 finally:
  release.set();thread.join(10)
