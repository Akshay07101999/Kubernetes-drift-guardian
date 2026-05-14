import boto3
import os
import glob
import json
from botocore.exceptions import ClientError

AWS_REGION = "ap-south-1"
TABLES = ["DriftEvents", "RiskRegister"]
BUCKET_NAME = "drift-guardian-dashboard-c5c596fb" # Found in terraform.tfstate

def clear_dynamodb():
    dynamodb = boto3.resource('dynamodb', region_name=AWS_REGION)
    for table_name in TABLES:
        try:
            table = dynamodb.Table(table_name)
            print(f"--- Clearing DynamoDB Table: {table_name} ---")
            
            # Scan for all items
            response = table.scan()
            items = response.get('Items', [])
            
            if not items:
                print(f"Table {table_name} is already empty.")
                continue

            print(f"Deleting {len(items)} items from {table_name}...")
            
            # Identify the primary key(s)
            # DriftEvents: drift_id
            # RiskRegister: exception_id
            pk = "drift_id" if table_name == "DriftEvents" else "exception_id"
            
            with table.batch_writer() as batch:
                for item in items:
                    batch.delete_item(Key={pk: item[pk]})
            
            print(f"Successfully cleared {table_name}.")
        except ClientError as e:
            print(f"Error clearing {table_name}: {e.response['Error']['Message']}")
        except Exception as e:
            print(f"Unexpected error clearing {table_name}: {e}")

def clear_s3():
    s3 = boto3.resource('s3', region_name=AWS_REGION)
    print(f"--- Checking S3 Bucket: {BUCKET_NAME} ---")
    try:
        bucket = s3.Bucket(BUCKET_NAME)
        # The user mentioned "snapshots". We'll look for anything that isn't dashboard code.
        # But to be safe, we'll only delete things in specific prefixes if we can find them.
        # Since we don't see any code uploading to S3, we'll check for 'snapshots/' or 'data/'.
        
        # Actually, if the user said "delete snapshots from s3", and we can't find where they are,
        # we'll list all objects and see if any look like snapshots (e.g. .json or .yaml in subfolders).
        
        objects = list(bucket.objects.all())
        if not objects:
            print(f"Bucket {BUCKET_NAME} is empty or not found.")
            return

        to_delete = []
        for obj in objects:
            # Avoid deleting dashboard files (index.html, user.html, etc.)
            if obj.key.endswith(('.html', '.js', '.css', '.png', '.ico')):
                continue
            # Also avoid the backup file
            if obj.key == "remediation_memory_backup.json":
                 continue
            
            # Anything else (json results, yaml snapshots) should be deleted
            print(f"Queueing deletion for S3 object: {obj.key}")
            to_delete.append({'Key': obj.key})

        if to_delete:
            print(f"Deleting {len(to_delete)} objects from S3...")
            bucket.delete_objects(Delete={'Objects': to_delete})
            print("Successfully cleared snapshots from S3.")
        else:
            print("No snapshots found in S3 (keeping dashboard files).")

    except ClientError as e:
        if e.response['Error']['Code'] == "NoSuchBucket":
            print(f"Bucket {BUCKET_NAME} does not exist. Skipping S3 cleanup.")
        else:
            print(f"Error accessing S3: {e.response['Error']['Message']}")
    except Exception as e:
        print(f"Unexpected error clearing S3: {e}")

def clear_local_files():
    print("--- Clearing Local Test Data ---")
    files_to_delete = [
        "audit_results.json",
        "batch_test_report.json",
        "latest_fix.yaml",
        "batch_new_report.json",
        "golden_test_results.json"
    ]
    
    for f in files_to_delete:
        if os.path.exists(f):
            os.remove(f)
            print(f"Deleted local file: {f}")

    # Clear hardened_manifests/*.yaml (Keep the directory)
    manifest_dir = "hardened_manifests"
    if os.path.exists(manifest_dir):
        files = glob.glob(os.path.join(manifest_dir, "*.yaml"))
        for f in files:
            os.remove(f)
            print(f"Deleted archived manifest: {os.path.basename(f)}")

    print("Local cleanup complete. (Note: remediation_memory.json cache preserved)")

if __name__ == "__main__":
    clear_dynamodb()
    clear_s3()
    clear_local_files()
    print("\nEnvironment Reset Complete.")
