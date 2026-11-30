"""One small offline layout batch; does not qualify a native allocator."""
import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'src/camera_runtime'))
from module_layout import Arena,Placement,Layout

def legacy():
    return Arena('cp-v5','cp-va',0x1b86000,8192,'precapture-v5',
        frozenset({'code','trace'}),'V5 retired native layout',False)

class ModuleLayout(unittest.TestCase):
    def test_inventory_does_not_offer_remaining_bytes(self):
        layout=Layout([legacy()])
        layout.add(Placement('precapture-v5','cp-v5',0,7572,'code',existing=True))
        layout.add(Placement('precapture-v5','cp-v5',7584,608,'trace',existing=True))
        self.assertEqual(layout.usage()['cp-v5']['remaining_bytes'],12)
        with self.assertRaisesRegex(ValueError,'locked'):
            layout.add(Placement('future-feature','cp-v5',7572,8,'code'))
    def test_images_cannot_host_code(self):
        arena=Arena('images','cp-phys:5',0,1024*1024,'native-images',frozenset({'images'}),'native allocator',True)
        with self.assertRaises(ValueError):Layout([arena]).add(Placement('feature','images',0,64,'code'))
    def test_code_and_mutable_state_are_separate(self):
        with self.assertRaises(ValueError):
            Arena('mixed','cp-va',0,8192,'platform',frozenset({'code','state'}),'candidate',True)
    def test_unlisted_padding_is_not_an_arena(self):
        with self.assertRaisesRegex(ValueError,'Unknown arena'):
            Layout([legacy()]).add(Placement('feature','text-padding',0,8,'code'))
    def test_overlap_failure_keeps_previous_plan(self):
        arena=Arena('code','model-va',0x10000,4096,'platform',frozenset({'code'}),'explicit model arena',True)
        layout=Layout([arena]);first=layout.add(Placement('one','code',0,128,'code'))
        with self.assertRaises(ValueError):layout.add(Placement('two','code',64,128,'code'))
        self.assertEqual(layout.placements,[first])
    def test_bounds_and_alignment(self):
        arena=Arena('code','model-va',0x10000,4096,'platform',frozenset({'code'}),'explicit model arena',True)
        for offset,size,alignment in [(4096,4,4),(1,4,4),(0,4,3),(-1,4,1)]:
            with self.assertRaises(ValueError):Layout([arena]).add(Placement('one','code',offset,size,'code',alignment))

if __name__=='__main__':unittest.main()
