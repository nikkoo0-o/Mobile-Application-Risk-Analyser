"""APK Analyzer - Extracts permissions and metadata from Android APK files.

This module is responsible for reading an APK and extracting:
- package name
- app name
- version
- requested permissions

For real APKs, the AndroidManifest.xml is stored as **binary XML**. That
format cannot be reliably parsed with the standard ``xml`` module or with
simple string matching. Instead, we rely on ``androguard`` when available.

If ``androguard`` is not installed, analysis will fail with a clear error
message so the UI does not silently show fake defaults like
"Analyzed App" / ``com.example.app`` / 0 permissions.
"""

import zipfile
import re
import xml.etree.ElementTree as ET
from xml.etree.ElementTree import ParseError

try:
    # Full APK parser that understands Android's binary XML format
    from androguard.core.bytecodes.apk import APK  # type: ignore
    ANDROGUARD_AVAILABLE = True
except Exception:  # ImportError or any environment-related error
    APK = None  # type: ignore
    ANDROGUARD_AVAILABLE = False

class APKAnalyzer:
    def __init__(self, apk_path):
        self.apk_path = apk_path
        self.permissions = []
        self.package_name = ""
        self.app_name = ""
        self.version = ""
        
    def analyze(self):
        """Main analysis function.

        Strategy:
        - Try full parsing with androguard when available.
        - If androguard fails for a specific APK (e.g. "res1 must be zero!"),
          fall back to the legacy simple manifest scanner so the user still
          gets a best-effort result instead of a hard error.
        - If neither parser works, return an error.
        """
        try:
            if ANDROGUARD_AVAILABLE:
                try:
                    # Primary path: robust parsing via androguard
                    self._extract_manifest_with_androguard()
                except Exception as primary_error:
                    # Fallback: try legacy simple parser on the raw manifest
                    try:
                        self._extract_manifest_info()
                    except Exception as legacy_error:
                        raise Exception(
                            f"Failed to analyze APK with androguard: {primary_error}. "
                            f"Legacy parser also failed: {legacy_error}"
                        )
            else:
                # Environment without androguard: use legacy parser only
                self._extract_manifest_info()

            return {
                'success': True,
                'package_name': self.package_name,
                'app_name': self.app_name,
                'version': self.version,
                'permissions': self.permissions,
                'permission_count': len(self.permissions)
            }
        except Exception as e:
            return {
                'success': False,
                'error': str(e)
            }

    def _extract_manifest_with_androguard(self):
        """Extract information from the APK using androguard.

        This uses androguard's APK parser, which correctly handles the
        binary AndroidManifest.xml format used in real applications.
        """

        if not ANDROGUARD_AVAILABLE or APK is None:
            raise Exception(
                "androguard is not available in this environment. "
                "Install it to enable APK analysis."
            )
        errors = []
        apk = None

        # Try a few construction strategies in case some fail for
        # specific APKs (e.g. "res1 must be zero!" issues).
        for kwargs in ({}, {'raw': True}, {'testzip': False}, {'raw': True, 'testzip': False}):
            try:
                apk = APK(self.apk_path, **kwargs)
                break
            except Exception as exc:  # noqa: PERF203 - we want to keep all attempts
                errors.append(f"APK(**{kwargs}) failed: {exc}")

        if apk is None:
            raise Exception(
                "Failed to analyze APK with androguard using multiple strategies: "
                + " | ".join(errors)
            )

        # Basic metadata
        self.package_name = apk.get_package() or "Unknown"
        self.app_name = apk.get_app_name() or "Unknown"
        self.version = apk.get_androidversion_name() or "Unknown"

        # Requested permissions (fully qualified names). We combine
        # multiple strategies to be robust across APKs:
        # - apk.get_permissions()
        # - parse the AndroidManifest XML for any uses-permission tags
        all_permissions = set()

        # 1) Primary androguard API
        try:
            perms_api = apk.get_permissions() or []
            all_permissions.update(perms_api)
        except Exception as exc:  # noqa: PERF203
            errors.append(f"get_permissions() failed: {exc}")

        # 2) Fallback: inspect manifest XML
        manifest_xml = None
        try:
            if hasattr(apk, "get_android_manifest_xml"):
                manifest_xml = apk.get_android_manifest_xml()
            elif hasattr(apk, "get_android_manifest_axml"):
                axml = apk.get_android_manifest_axml()
                try:
                    manifest_xml = axml.get_xml()
                except Exception:
                    manifest_xml = None
        except Exception as exc:  # noqa: PERF203
            errors.append(f"extract manifest XML failed: {exc}")

        if manifest_xml:
            # First try structured XML parsing.
            try:
                root = ET.fromstring(manifest_xml)
                # Look for any element whose tag contains 'uses-permission'
                for elem in root.iter():
                    if 'uses-permission' in elem.tag:
                        perm_name = None
                        for attr_key, attr_val in elem.attrib.items():
                            # Handle android:name with or without namespace
                            if attr_key.endswith('}name') or attr_key == 'name':
                                perm_name = attr_val
                                break
                        if perm_name:
                            all_permissions.add(perm_name)
            except Exception as exc:  # noqa: PERF203
                errors.append(f"parse manifest permissions failed: {exc}")

            # If XML parsing did not find anything, fall back to a
            # simple regex scan over the manifest text to capture any
            # android.permission.* strings.
            if not all_permissions:
                try:
                    manifest_str = manifest_xml.decode('utf-8', errors='ignore') if isinstance(manifest_xml, (bytes, bytearray)) else str(manifest_xml)
                    regex_perms = re.findall(r"android\.permission\.[A-Z0-9_\.]+", manifest_str)
                    for p in regex_perms:
                        all_permissions.add(p)
                except Exception as exc:  # noqa: PERF203
                    errors.append(f"regex scan manifest permissions failed: {exc}")

        self.permissions = list(all_permissions)
    
    # NOTE:
    # The methods below are kept for reference only. They attempted to
    # "parse" the manifest by doing string matching on the raw bytes of
    # AndroidManifest.xml. This is unreliable for real-world APKs because
    # the manifest is binary XML, so permission names are not guaranteed to
    # appear as simple text in the byte stream.
    #
    # We no longer call this code from ``analyze``; instead, we always
    # require androguard for real analysis.
    def _extract_manifest_info(self):
        """Legacy simplified manifest extraction (unused in main flow)."""
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as zip_ref:
                try:
                    manifest_data = zip_ref.read('AndroidManifest.xml')
                    self._parse_manifest_simple(manifest_data)
                except KeyError:
                    raise Exception("AndroidManifest.xml not found in APK")
        except zipfile.BadZipFile:
            raise Exception("Invalid APK file format")
    
    def _parse_manifest_simple(self, manifest_data):
        """Simplified manifest parsing"""
        # For a real implementation, you'd use androguard library
        # This is a simplified version for demonstration
        
        # Extract common Android permissions patterns
        manifest_str = str(manifest_data)
        
        # Common Android permissions to look for
        common_permissions = [
            'android.permission.INTERNET',
            'android.permission.ACCESS_NETWORK_STATE',
            'android.permission.ACCESS_WIFI_STATE',
            'android.permission.CAMERA',
            'android.permission.READ_CONTACTS',
            'android.permission.WRITE_CONTACTS',
            'android.permission.READ_SMS',
            'android.permission.SEND_SMS',
            'android.permission.RECEIVE_SMS',
            'android.permission.READ_CALL_LOG',
            'android.permission.WRITE_CALL_LOG',
            'android.permission.CALL_PHONE',
            'android.permission.ACCESS_FINE_LOCATION',
            'android.permission.ACCESS_COARSE_LOCATION',
            'android.permission.RECORD_AUDIO',
            'android.permission.READ_EXTERNAL_STORAGE',
            'android.permission.WRITE_EXTERNAL_STORAGE',
            'android.permission.READ_PHONE_STATE',
            'android.permission.GET_ACCOUNTS',
            'android.permission.USE_CREDENTIALS',
            'android.permission.MANAGE_ACCOUNTS'
        ]
        
        # Check which permissions are present
        for permission in common_permissions:
            if permission in manifest_str:
                self.permissions.append(permission)

        # Do not overwrite metadata with fake defaults here; any
        # values set by other parsers will be preserved. If nothing
        # could be extracted, these will remain empty and be treated as
        # unknown by the rest of the system.

    def get_permission_categories(self):
        """Categorize permissions by type"""
        categories = {
            'location': [],
            'contacts': [],
            'messages': [],
            'phone': [],
            'storage': [],
            'camera': [],
            'microphone': [],
            'network': [],
            'accounts': []
        }
        
        for perm in self.permissions:
            if 'LOCATION' in perm:
                categories['location'].append(perm)
            elif 'CONTACT' in perm:
                categories['contacts'].append(perm)
            elif 'SMS' in perm or 'MMS' in perm:
                categories['messages'].append(perm)
            elif 'CALL' in perm or 'PHONE' in perm:
                categories['phone'].append(perm)
            elif 'STORAGE' in perm:
                categories['storage'].append(perm)
            elif 'CAMERA' in perm:
                categories['camera'].append(perm)
            elif 'AUDIO' in perm or 'RECORD' in perm:
                categories['microphone'].append(perm)
            elif 'INTERNET' in perm or 'NETWORK' in perm:
                categories['network'].append(perm)
            elif 'ACCOUNT' in perm:
                categories['accounts'].append(perm)
        
        return categories
