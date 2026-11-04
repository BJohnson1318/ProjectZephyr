from main import setup_parser
from modules.recon import run_recon
import sys

def test_valid_module():
    parser = setup_parser
    current_modules = ["recon"]
    if len(sys.argv) == 3:
        if sys.argv[1] == "--module":    
            module = sys.argv[2]
            if module in current_modules:
                for mod in current_modules:
                    if module == mod:
                        print(f"{module} is being activated")
            else:
                print("Not an active Module")
    else:
        print("Invalid Module selected")