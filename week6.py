import requests
import os
import hashlib
from urllib.parse import urlparse
from pathlib import Path

def calculate_image_hash(content):
    """Calculate SHA-256 hash of image content to detect duplicates."""
    return hashlib.sha256(content).hexdigest()

def sanitize_filename(filename):
    """Sanitize filename to prevent directory traversal or invalid characters."""
    # Remove or replace dangerous characters
    invalid_chars = '<>:"|?*\\/'
    for char in invalid_chars:
        filename = filename.replace(char, '_')
    # Ensure filename isn't empty or just dots
    if not filename or filename.strip('.') == '':
        return "downloaded_image.jpg"
    # Limit filename length
    if len(filename) > 255:
        name, ext = os.path.splitext(filename)
        filename = name[:255-len(ext)] + ext
    return filename

def get_safe_filename_from_url(url, existing_files):
    """Extract and sanitize a filename from URL, avoiding duplicates."""
    parsed_url = urlparse(url)
    filename = os.path.basename(parsed_url.path)
    
    # If no filename in URL, generate one
    if not filename or '.' not in filename:
        # Use last part of path or generate from URL hash
        path_parts = parsed_url.path.rstrip('/').split('/')
        if path_parts and path_parts[-1]:
            filename = path_parts[-1]
        else:
            filename = "image_" + hashlib.md5(url.encode()).hexdigest()[:8] + ".jpg"
    
    # Sanitize the filename
    filename = sanitize_filename(filename)
    
    # Add extension if missing
    if '.' not in filename:
        filename += ".jpg"
    
    # Avoid duplicates by adding numbered suffix
    base_name, ext = os.path.splitext(filename)
    counter = 1
    original_filename = filename
    while filename in existing_files:
        filename = f"{base_name}_{counter}{ext}"
        counter += 1
        # Prevent infinite loop (unlikely but safe)
        if counter > 1000:
            filename = f"{base_name}_{hashlib.md5(url.encode()).hexdigest()[:8]}{ext}"
            break
    
    return filename

def check_image_headers(response):
    """Check important HTTP headers before saving content."""
    headers_warnings = []
    
    # Check Content-Type to ensure it's an image
    content_type = response.headers.get('content-type', '').lower()
    if not any(img_type in content_type for img_type in ['image/', 'jpeg', 'jpg', 'png', 'gif', 'webp', 'bmp', 'svg']):
        headers_warnings.append(f"⚠ Warning: Content-Type '{content_type}' may not be an image")
    
    # Check Content-Length for very large files
    content_length = response.headers.get('content-length')
    if content_length:
        try:
            size_mb = int(content_length) / (1024 * 1024)
            if size_mb > 50:  # Warn for files over 50MB
                headers_warnings.append(f"⚠ Warning: Large file ({size_mb:.1f} MB) - ensure you have enough space")
        except ValueError:
            pass
    
    # Check for suspicious headers
    if 'content-disposition' in response.headers:
        content_disp = response.headers['content-disposition'].lower()
        if 'attachment' in content_disp and 'filename=' in content_disp:
            # Extract suggested filename
            try:
                suggested_filename = content_disp.split('filename=')[1].strip('"\'')
                headers_warnings.append(f"ℹ Server suggests filename: {suggested_filename}")
            except IndexError:
                pass
    
    return headers_warnings

def download_single_image(url, existing_hashes=None):
    """Download a single image with comprehensive error handling and safety checks."""
    if existing_hashes is None:
        existing_hashes = set()
    
    try:
        print(f"\nAttempting to fetch: {url}")
        
        # Fetch the image with timeout
        response = requests.get(url, timeout=15, headers={
            'User-Agent': 'Ubuntu Image Fetcher/1.0 (Educational Purpose; Respectful of Servers)'
        })
        
        # Check HTTP status
        response.raise_for_status()
        
        # Check headers for warnings
        header_warnings = check_image_headers(response)
        for warning in header_warnings:
            print(warning)
        
        # Calculate hash to check for duplicates
        content_hash = calculate_image_hash(response.content)
        if content_hash in existing_hashes:
            print("✗ Skipped: Duplicate image detected")
            return False, None, content_hash
        
        # Get list of existing files in directory
        existing_files = set(os.listdir("Fetched_Images")) if os.path.exists("Fetched_Images") else set()
        
        # Generate safe filename
        filename = get_safe_filename_from_url(url, existing_files)
        
        # Create directory if it doesn't exist
        os.makedirs("Fetched_Images", exist_ok=True)
        
        # Save the image
        filepath = os.path.join("Fetched_Images", filename)
        
        # Security precaution: Verify we're not writing outside intended directory
        if not Path(filepath).resolve().is_relative_to(Path("Fetched_Images").resolve()):
            print("✗ Security error: Attempted directory traversal detected")
            return False, None, content_hash
        
        with open(filepath, 'wb') as f:
            f.write(response.content)
            
        print(f"✓ Successfully fetched: {filename}")
        print(f"✓ Image saved to {filepath}")
        
        return True, filename, content_hash
        
    except requests.exceptions.Timeout:
        print("✗ Connection timeout: Server took too long to respond")
    except requests.exceptions.ConnectionError:
        print("✗ Connection error: Could not connect to server")
    except requests.exceptions.HTTPError as e:
        print(f"✗ HTTP Error {response.status_code}: {e}")
    except requests.exceptions.RequestException as e:
        print(f"✗ Network error: {e}")
    except PermissionError:
        print("✗ Permission denied: Cannot write to Fetched_Images directory")
    except OSError as e:
        print(f"✗ File system error: {e}")
    except Exception as e:
        print(f"✗ Unexpected error: {e}")
    
    return False, None, None

def download_multiple_images():
    """Handle multiple URLs entered by user."""
    print("\nEnter image URLs (one per line). Press Enter on empty line to finish:")
    
    urls = []
    while True:
        url = input().strip()
        if not url:
            break
        urls.append(url)
    
    if not urls:
        print("No URLs provided.")
        return
    
    # Create directory if it doesn't exist
    os.makedirs("Fetched_Images", exist_ok=True)
    
    # Get hashes of existing images to prevent duplicates
    existing_hashes = set()
    if os.path.exists("Fetched_Images"):
        for filename in os.listdir("Fetched_Images"):
            filepath = os.path.join("Fetched_Images", filename)
            try:
                with open(filepath, 'rb') as f:
                    content = f.read()
                    existing_hashes.add(calculate_image_hash(content))
            except Exception:
                # Skip files we can't read
                pass
    
    successful_downloads = 0
    total_urls = len(urls)
    
    for i, url in enumerate(urls, 1):
        print(f"\n--- Processing URL {i} of {total_urls} ---")
        success, filename, content_hash = download_single_image(url, existing_hashes)
        if success:
            successful_downloads += 1
            if content_hash:
                existing_hashes.add(content_hash)
    
    print(f"\n📊 Summary: {successful_downloads}/{total_urls} images downloaded successfully")

def main():
    """Main function following Ubuntu principles of community and respect."""
    print("Welcome to the Ubuntu Image Fetcher")
    print("A tool for mindfully collecting images from the web")
    print("Respecting servers, users, and the digital community\n")
    
    # Ask user if they want to download single or multiple images
    choice = input("Download single image or multiple images? (s/m): ").strip().lower()
    
    if choice == 'm':
        download_multiple_images()
    else:
        # Single image download
        url = input("\nPlease enter the image URL: ").strip()
        
        if not url:
            print("No URL provided. Exiting.")
            return
        
        # Create directory if it doesn't exist
        os.makedirs("Fetched_Images", exist_ok=True)
        
        # Get hashes of existing images
        existing_hashes = set()
        for filename in os.listdir("Fetched_Images"):
            filepath = os.path.join("Fetched_Images", filename)
            try:
                with open(filepath, 'rb') as f:
                    content = f.read()
                    existing_hashes.add(calculate_image_hash(content))
            except Exception:
                pass
        
        # Download the image
        success, filename, content_hash = download_single_image(url, existing_hashes)
        
        if success:
            print("\nConnection strengthened. Community enriched.")
        else:
            print("\nNo image was saved. Please try again with a different URL.")

if __name__ == "__main__":
    main()