import yaml
import os
import json

def audit_config(config_path):
    """Loads a config file and checks it against defined policies. Returns a structured report."""
    print(f"--- Running audit on {config_path} ---")
    
    if not os.path.exists(config_path):
        return {"status": "Error", "score": 0, "details": [{"policy": "File System", "rule": "Configuration file not found.", "severity": "CRITICAL"}]}

    try:
        with open(config_path, 'r') as f:
            config_data = yaml.safe_load(f)
    except Exception as e:
        return {"status": "Error", "score": 0, "details": [{"policy": "Parsing", "rule": f"Error loading YAML: {e}", "severity": "CRITICAL"}]}

    violations = []
    score = 100
    
    # --- Policy Check 1: Structural Integrity (CRITICAL) ---
    if 'services' not in config_data or not isinstance(config_data.get('services'), list):
        violations.append({"policy": "Structure", "rule": "Missing 'services' list.", "target": "Global", "severity": "CRITICAL"})
        score -= 50
    else:
        # --- Policy Check 2: Service-Level Integrity (SECURITY) ---
        all_services_compliant = True
        for i, service in enumerate(config_data['services']):
            service_name = service.get('name', f'Service_{i}')
            service_compliant = True
            
            # Sub-Policy 2a: Port Definition
            if 'port' not in service:
                violations.append({"policy": "Security", "rule": "Service must define an exposed port.", "target": service_name, "severity": "CRITICAL"})
                score -= 20
                service_compliant = False
            else:
                violations.append({"policy": "Security", "rule": "Port correctly defined.", "target": service_name, "severity": "PASS"})
            
            # Sub-Policy 2b: Mandatory Labeling
            if 'labels' not in service or 'environment' not in service['labels']:
                 violations.append({"policy": "Structure", "rule": "Service must define 'environment' label.", "target": service_name, "severity": "WARNING"})
                 score -= 10
                 service_compliant = False

            if not service_compliant:
                all_services_compliant = False
        
        # Check overall service compliance bonus
        if all_services_compliant:
            violations.append({"policy": "Security", "rule": "All services are fully compliant.", "target": "Global", "severity": "PASS"})
            score += 5 

    # --- Policy Check 3: Resource Allocation (PERFORMANCE) ---
    cpu_limit = config_data.get('resources', {}).get('cpu_limit', 0.0)
    if 'resources' in config_data and cpu_limit < 0.1:
         violations.append({"policy": "Performance", "rule": "CPU limit is set below 10% threshold.", "target": "Resources", "severity": "WARNING"})
         score -= 10
    
    # --- Finalization ---
    report = {
        "status": "PASS" if score >= 80 else "FAIL",
        "score": score,
        "details": violations
    }
    return report

if __name__ == "__main__":
    # Run on a sample config to demonstrate functionality
    sample_config_path = "sample_config.yaml"
    result = audit_config(sample_config_path)
    
    print("\n============================================")
    print("🚀 CONFIGURATION AUDIT REPORT")
    print("============================================")
    print(f"STATUS: {result['status']} (Compliance Score: {result['score']}%)")
    print("--------------------------------------------")
    
    # Output details in a clean, machine-readable JSON format
    print("DETAILED_VIOLATIONS:")
    print(json.dumps(result['details'], indent=4))