#!/usr/bin/env python3
"""
Trivy Container Vulnerability Scanner Integration

Automatically scans container images for CVEs and enriches the threat intelligence database.
Integrates with existing database and event bus for real-time updates.

Usage:
    # Scan a single image
    scanner = TrivyScanner()
    scanner.scan_image("nginx:latest")

    # Scan multiple images
    for image in ["postgres:15", "redis:7"]:
        scanner.scan_image(image)
"""

import subprocess
import json
import sys
import os
from datetime import datetime
from typing import Dict, List, Optional
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from database import ThreatIntelDB
from core.event_bus import ThreatEventBus


class TrivyScanner:
    """Scan container images for vulnerabilities using Trivy."""

    def __init__(self):
        """Initialize scanner with database and event bus connections."""
        self.db = ThreatIntelDB()
        self.event_bus = ThreatEventBus()
        self.check_trivy_installed()

    def check_trivy_installed(self) -> bool:
        """Check if Trivy is installed and accessible."""
        try:
            result = subprocess.run(
                ['trivy', '--version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0:
                version = result.stdout.strip()
                print(f"✅ Trivy installed: {version}")
                return True
            else:
                print("⚠️  Trivy command failed")
                return False
        except FileNotFoundError:
            print("❌ Trivy not installed!")
            print("\nInstallation instructions:")
            print("  macOS:  brew install trivy")
            print("  Linux:  See https://aquasecurity.github.io/trivy/latest/getting-started/installation/")
            print("  Docker: docker pull aquasec/trivy:latest")
            return False
        except subprocess.TimeoutExpired:
            print("⚠️  Trivy command timed out")
            return False

    def scan_image(self, image_name: str, severity: str = "HIGH,CRITICAL") -> Optional[Dict]:
        """
        Scan a container image for vulnerabilities.

        Args:
            image_name: Docker image name (e.g., "nginx:latest", "postgres:15")
            severity: Comma-separated severity levels to report (default: "HIGH,CRITICAL")

        Returns:
            dict with scan results including CVE count, or None on failure
        """
        print(f"\n🔍 Scanning {image_name} with Trivy...")
        print(f"   Severity filter: {severity}")

        try:
            result = subprocess.run(
                [
                    'trivy', 'image',
                    '--format', 'json',
                    '--severity', severity,
                    '--quiet',
                    image_name
                ],
                capture_output=True,
                text=True,
                timeout=300  # 5 minute timeout
            )

            if result.returncode != 0:
                print(f"❌ Trivy scan failed: {result.stderr}")
                return None

            scan_data = json.loads(result.stdout)
            return self.process_results(scan_data, image_name)

        except subprocess.TimeoutExpired:
            print(f"❌ Trivy scan timed out for {image_name}")
            return None
        except json.JSONDecodeError as e:
            print(f"❌ Failed to parse Trivy output: {e}")
            return None
        except Exception as e:
            print(f"❌ Unexpected error during scan: {e}")
            return None

    def process_results(self, scan_data: dict, image_name: str) -> Dict:
        """
        Process Trivy scan results and save to database.

        Args:
            scan_data: Raw Trivy scan output (JSON format)
            image_name: Docker image name being scanned

        Returns:
            dict with processing summary
        """
        cve_count = 0
        critical_count = 0
        high_count = 0
        cves_processed = []

        # Extract metadata from scan
        artifact_name = scan_data.get('ArtifactName', image_name)
        artifact_type = scan_data.get('ArtifactType', 'container_image')

        for result in scan_data.get('Results', []):
            target = result.get('Target', 'unknown')
            result_class = result.get('Class', 'os-pkgs')

            for vuln in result.get('Vulnerabilities', []):
                cve_id = vuln.get('VulnerabilityID')
                if not cve_id:
                    continue

                title = vuln.get('Title', '')
                severity = vuln.get('Severity', 'UNKNOWN')
                description = vuln.get('Description', '')
                pkg_name = vuln.get('PkgName', '')
                installed_version = vuln.get('InstalledVersion', '')
                fixed_version = vuln.get('FixedVersion', '')

                # Extract CVSS score
                cvss_score = 0.0
                cvss_data = vuln.get('CVSS', {})
                if isinstance(cvss_data, dict):
                    # Try NVD first, then vendor-specific
                    nvd_v3 = cvss_data.get('nvd', {}).get('V3Score')
                    vendor_v3 = cvss_data.get('redhat', {}).get('V3Score') or \
                               cvss_data.get('ghsa', {}).get('V3Score')
                    cvss_score = nvd_v3 or vendor_v3 or 0.0

                # Get published date
                published_date = vuln.get('PublishedDate')

                # Build affected components list
                affected_components = [
                    image_name,
                    f"{pkg_name}@{installed_version}" if pkg_name else target
                ]

                # Check for exploit availability (Trivy doesn't provide this, estimate from severity)
                exploit_available = False  # Conservative default

                # Enhanced description
                full_description = description
                if pkg_name:
                    full_description = (
                        f"[{image_name}] Vulnerability in {pkg_name} "
                        f"(installed: {installed_version}"
                    )
                    if fixed_version:
                        full_description += f", fixed in: {fixed_version}"
                    full_description += f"). {description}"

                # Save to database
                try:
                    self.db.save_cve(
                        cve_id=cve_id,
                        title=title,
                        description=full_description,
                        cvss_score=cvss_score,
                        severity=severity,
                        published_date=published_date,
                        is_container_related=True,
                        affected_components=affected_components,
                        exploit_available=exploit_available
                    )

                    # Publish event to Redis for real-time dashboard updates
                    self.event_bus.publish_cve_found(
                        cve_id=cve_id,
                        title=title,
                        cvss_score=cvss_score,
                        severity=severity,
                        is_container_related=True,
                        affected_components=affected_components,
                        metadata={
                            'image_name': image_name,
                            'package_name': pkg_name,
                            'installed_version': installed_version,
                            'fixed_version': fixed_version,
                            'scan_target': target,
                            'scan_time': datetime.utcnow().isoformat()
                        }
                    )

                    cves_processed.append(cve_id)
                    cve_count += 1

                    if severity == 'CRITICAL':
                        critical_count += 1
                    elif severity == 'HIGH':
                        high_count += 1

                except Exception as e:
                    print(f"⚠️  Failed to save CVE {cve_id}: {e}")

        # Print summary
        print(f"\n✅ Scan complete for {image_name}")
        print(f"   Total CVEs: {cve_count}")
        print(f"   CRITICAL: {critical_count}")
        print(f"   HIGH: {high_count}")

        if cve_count > 0:
            print(f"\n📊 Sample CVEs found:")
            for cve_id in cves_processed[:5]:
                print(f"   - {cve_id}")
            if len(cves_processed) > 5:
                print(f"   ... and {len(cves_processed) - 5} more")

        return {
            "image": image_name,
            "cve_count": cve_count,
            "critical_count": critical_count,
            "high_count": high_count,
            "cves": cves_processed
        }

    def scan_multiple_images(self, images: List[str], severity: str = "HIGH,CRITICAL") -> List[Dict]:
        """
        Scan multiple container images.

        Args:
            images: List of image names to scan
            severity: Severity filter for all scans

        Returns:
            List of scan result dictionaries
        """
        results = []
        print(f"\n{'='*60}")
        print(f"Trivy Container Security Scan")
        print(f"{'='*60}")
        print(f"Images to scan: {len(images)}")
        print(f"Severity filter: {severity}")

        for idx, image in enumerate(images, 1):
            print(f"\n[{idx}/{len(images)}] Scanning {image}...")
            result = self.scan_image(image, severity)
            if result:
                results.append(result)

        # Print overall summary
        print(f"\n{'='*60}")
        print(f"Scan Summary")
        print(f"{'='*60}")
        total_cves = sum(r['cve_count'] for r in results)
        total_critical = sum(r['critical_count'] for r in results)
        total_high = sum(r['high_count'] for r in results)

        print(f"Images scanned: {len(results)}/{len(images)}")
        print(f"Total CVEs: {total_cves}")
        print(f"CRITICAL: {total_critical}")
        print(f"HIGH: {total_high}")

        return results

    def get_scan_statistics(self) -> Dict:
        """Get statistics on container-related CVEs in database."""
        stats = self.db.get_container_cve_stats()
        return stats

    def close(self):
        """Clean up resources."""
        if hasattr(self, 'db'):
            self.db.close()
        if hasattr(self, 'event_bus'):
            self.event_bus.close()


if __name__ == "__main__":
    """Test Trivy integration with common container images."""

    print("╔════════════════════════════════════════════════════════════╗")
    print("║   Trivy Container Vulnerability Scanner Integration       ║")
    print("╚════════════════════════════════════════════════════════════╝\n")

    # Initialize scanner
    scanner = TrivyScanner()

    # Test images (common container images with known vulnerabilities)
    test_images = [
        "nginx:latest",
        "postgres:15",
        "redis:7",
        "node:19",
    ]

    print("\n⚠️  This will scan the following container images:")
    for img in test_images:
        print(f"   - {img}")

    print("\n⚠️  This may take several minutes and will:")
    print("   - Download images if not already cached")
    print("   - Scan for HIGH and CRITICAL vulnerabilities")
    print("   - Save CVEs to the database")
    print("   - Publish real-time events to Redis")

    response = input("\nProceed with scan? (yes/no): ").strip().lower()

    if response == 'yes':
        try:
            results = scanner.scan_multiple_images(test_images)

            # Get updated statistics
            print("\n" + "="*60)
            print("Database Statistics")
            print("="*60)
            stats = scanner.get_scan_statistics()
            print(f"Total container CVEs in database: {stats.get('total_container_cves', 0)}")
            print(f"CRITICAL: {stats.get('critical_count', 0)}")
            print(f"HIGH: {stats.get('high_count', 0)}")

            print("\n✅ Trivy integration test complete!")
            print("\nNext steps:")
            print("  1. View CVEs in database:")
            print("     docker exec threat-intel-postgres psql -U postgres -d threat_intel -c")
            print("     \"SELECT cve_id, severity, cvss_score FROM cves WHERE is_container_related=TRUE LIMIT 10;\"")
            print("\n  2. Check API endpoint:")
            print("     curl http://localhost:8000/api/v1/cves/container-related")
            print("\n  3. Open dashboard to see real-time updates:")
            print("     http://localhost:5173")

        except KeyboardInterrupt:
            print("\n\n⚠️  Scan interrupted by user")
        except Exception as e:
            print(f"\n❌ Error during scan: {e}")
        finally:
            scanner.close()
    else:
        print("\n❌ Scan cancelled")
        scanner.close()
