"""Small follow-up kit for tool inventory and rejected-claim diagnostics."""

import importlib.util
import json
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('review_builder', REPO / 'scripts/build_vm_live_review_package.py')
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)
review.PACKAGE = 'AgentRF_tool_inventory_update.zip'
review.LAUNCHER = 'CHAY_CAP_NHAT_TOOL_INVENTORY.txt'
review.STAGES = ('01_CAP_NHAT_TOOL_INVENTORY.ps1', '02_CHAY_LAI_TOOL_INVENTORY_DEV.ps1')
review.OLD = {
    'tools.py': 'b8473a57f8310ebf03c752a5326e419a74179e432354c575d1d550619e45e9cf',
    'backends.py': 'd553dc5f7fb5be637ec35197a31cf22bf4674ffc56978b746da9639f667bd9a4',
    'agent.py': 'aad22baa25d65ee8d37d9002306797bee5c261605a2b4b68706e6a304f546bde',
}
review.RUN_PREFIX = 'agent-tool-inventory-dev-'
review.SUMMARY_STATUS = 'dev_in_sample_tool_inventory_live_run'
review.SUCCESS_LINE = 'LIVE TOOL INVENTORY DEV RUN RECORDED'
review.FRESH_EXTRA = '''
instance.set_available_tools(['inspect_packing'])
from agent_rf.tools import StaticTools
if not callable(StaticTools.available_external_tools):
    raise ValueError('Static tool inventory API missing')
'''


def build(output_dir):
    return review.build(output_dir)


if __name__ == '__main__':
    print(json.dumps(build(REPO.parent / 'outputs'), indent=2))
