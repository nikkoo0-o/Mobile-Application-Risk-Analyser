"""Risk Classifier - Determines risk level based on APK permissions.

This module now supports two modes:

1. ML-based classification
    - Uses a model trained on CICAndMal2017-style permission data.
    - Model file: ``models/permission_risk_model.joblib``
    - Feature list: ``models/permission_features.json``

2. Rule-based fallback
    - Uses fixed dangerous/moderate/safe permission lists.
    - Activated when the ML model files are not present.
"""

import json
import os
from typing import List, Optional

import numpy as np
import joblib

class RiskClassifier:
    def __init__(self):
        # Attempt to load ML model trained on CICAndMal2017
        self.model = None
        self.feature_permissions: Optional[List[str]] = None

        base_dir = os.path.dirname(os.path.abspath(__file__))
        model_path = os.path.join(base_dir, 'models', 'permission_risk_model.joblib')
        features_path = os.path.join(base_dir, 'models', 'permission_features.json')

        if os.path.exists(model_path) and os.path.exists(features_path):
            try:
                self.model = joblib.load(model_path)
                with open(features_path, 'r', encoding='utf-8') as f:
                    self.feature_permissions = json.load(f)
            except Exception:
                # If loading fails, silently fall back to rule-based mode
                self.model = None
                self.feature_permissions = None

        # Define dangerous permissions
        self.dangerous_permissions = [
            'android.permission.READ_SMS',
            'android.permission.SEND_SMS',
            'android.permission.RECEIVE_SMS',
            'android.permission.READ_CONTACTS',
            'android.permission.WRITE_CONTACTS',
            'android.permission.READ_CALL_LOG',
            'android.permission.WRITE_CALL_LOG',
            'android.permission.CALL_PHONE',
            'android.permission.RECORD_AUDIO',
            'android.permission.ACCESS_FINE_LOCATION',
            'android.permission.GET_ACCOUNTS',
            'android.permission.USE_CREDENTIALS',
            'android.permission.MANAGE_ACCOUNTS'
        ]
        
        # Define moderate risk permissions
        self.moderate_permissions = [
            'android.permission.CAMERA',
            'android.permission.ACCESS_COARSE_LOCATION',
            'android.permission.READ_EXTERNAL_STORAGE',
            'android.permission.WRITE_EXTERNAL_STORAGE',
            'android.permission.READ_PHONE_STATE'
        ]
        
        # Define safe permissions
        self.safe_permissions = [
            'android.permission.INTERNET',
            'android.permission.ACCESS_NETWORK_STATE',
            'android.permission.ACCESS_WIFI_STATE',
            'android.permission.VIBRATE',
            'android.permission.WAKE_LOCK'
        ]
    
    def classify(self, analysis_result):
        """Classify the risk level of the app"""
        if not analysis_result.get('success'):
            return {
                'risk_level': 'unknown',
                'risk_score': 0,
                'message': 'Could not analyze the app',
                'details': analysis_result.get('error', 'Unknown error')
            }
        
        permissions = analysis_result.get('permissions', [])

        # Prefer ML-based classification when model is available, even if
        # the permission list is empty (the model will see an all-zero
        # feature vector and still produce a probability).
        if self.model is not None and self.feature_permissions:
            return self._classify_with_model(analysis_result, permissions)

        # Fallback: rule-based scoring
        dangerous_count = sum(1 for p in permissions if p in self.dangerous_permissions)
        moderate_count = sum(1 for p in permissions if p in self.moderate_permissions)
        
        risk_level = self._determine_risk_level(dangerous_count, moderate_count, len(permissions))
        raw_score = self._calculate_risk_score(dangerous_count, moderate_count, len(permissions))
        risk_score = self._align_rule_based_score_with_level(raw_score, risk_level)

        details = self._generate_details(permissions, dangerous_count, moderate_count)

        return {
            'risk_level': risk_level,
            'risk_score': risk_score,
            'message': self._get_risk_message(risk_level),
            'details': details,
            'permissions': permissions,
            'permission_count': len(permissions),
            'dangerous_count': dangerous_count,
            'moderate_count': moderate_count,
            'package_name': analysis_result.get('package_name', 'Unknown'),
            'app_name': analysis_result.get('app_name', 'Unknown App'),
            'version': analysis_result.get('version', 'Unknown')
        }

    def _classify_with_model(self, analysis_result, permissions):
        """Classify risk using the trained ML model.

        The model is trained on CICAndMal2017-style data where each
        feature corresponds to a specific permission being requested.
        """

        # Build feature vector aligned with training-time permission list
        feature_vec = np.zeros(len(self.feature_permissions), dtype=int)
        perm_set = set(permissions)
        for idx, perm in enumerate(self.feature_permissions):
            if perm in perm_set:
                feature_vec[idx] = 1

        # Model is assumed to output [prob_benign, prob_malicious]
        try:
            proba = self.model.predict_proba(feature_vec.reshape(1, -1))[0]
            # Probability that the app is malicious
            malicious_prob = float(proba[1]) if len(proba) > 1 else float(proba[0])
        except Exception:
            # If anything goes wrong, fall back to rule-based method
            dangerous_count = sum(1 for p in permissions if p in self.dangerous_permissions)
            moderate_count = sum(1 for p in permissions if p in self.moderate_permissions)
            risk_level = self._determine_risk_level(dangerous_count, moderate_count, len(permissions))
            raw_score = self._calculate_risk_score(dangerous_count, moderate_count, len(permissions))
            risk_score = self._align_rule_based_score_with_level(raw_score, risk_level)
            details = self._generate_details(permissions, dangerous_count, moderate_count)
            return {
                'risk_level': risk_level,
                'risk_score': risk_score,
                'message': self._get_risk_message(risk_level),
                'details': details,
                'permissions': permissions,
                'permission_count': len(permissions),
                'dangerous_count': dangerous_count,
                'moderate_count': moderate_count,
                'package_name': analysis_result.get('package_name', 'Unknown'),
                'app_name': analysis_result.get('app_name', 'Unknown App'),
                'version': analysis_result.get('version', 'Unknown')
            }

        # Score is malicious probability as 0–100; level uses same bands as the UI legend.
        risk_score = max(0, min(100, int(round(malicious_prob * 100))))
        risk_level = self._risk_level_from_score(risk_score)

        # Generate details and annotate summary with ML info
        dangerous_count = sum(1 for p in permissions if p in self.dangerous_permissions)
        moderate_count = sum(1 for p in permissions if p in self.moderate_permissions)
        details = self._generate_details(permissions, dangerous_count, moderate_count)
        details['summary'].append(f"ML model malicious probability: {risk_score}%")

        return {
            'risk_level': risk_level,
            'risk_score': risk_score,
            'message': self._get_risk_message(risk_level),
            'details': details,
            'permissions': permissions,
            'permission_count': len(permissions),
            'dangerous_count': dangerous_count,
            'moderate_count': moderate_count,
            'package_name': analysis_result.get('package_name', 'Unknown'),
            'app_name': analysis_result.get('app_name', 'Unknown App'),
            'version': analysis_result.get('version', 'Unknown'),
            # Expose raw ML malicious probability for UI display
            'ml_malicious_probability': malicious_prob
        }

    def _risk_level_from_score(self, risk_score: int) -> str:
        """Map 0–100 score to levels (must match UI legend in index.html)."""
        if risk_score >= 70:
            return 'high'
        if risk_score >= 40:
            return 'medium'
        return 'low'

    def _align_rule_based_score_with_level(self, raw_score: int, risk_level: str) -> int:
        """Rule-based level comes from permission heuristics; raw_score uses a
        separate weighting and can sit outside the legend band (e.g. Medium
        with score 26). Clamp the displayed score into the band for risk_level
        so the progress bar and legend stay consistent.
        """
        raw_score = max(0, min(100, int(raw_score)))
        if risk_level == 'low':
            return min(39, raw_score)
        if risk_level == 'medium':
            return max(40, min(69, raw_score))
        if risk_level == 'high':
            return max(70, min(100, raw_score))
        return raw_score
    
    def _determine_risk_level(self, dangerous_count, moderate_count, total_permissions):
        """Determine risk level based on permission counts"""
        # High risk: Multiple dangerous permissions or dangerous combinations
        if dangerous_count >= 3:
            return 'high'
        elif dangerous_count >= 1 and moderate_count >= 3:
            return 'high'
        
        # Medium risk: Some dangerous or many moderate permissions
        elif dangerous_count >= 1 or moderate_count >= 3:
            return 'medium'
        elif moderate_count >= 1:
            return 'medium'
        
        # Low risk: Only safe permissions
        else:
            return 'low'
    
    def _calculate_risk_score(self, dangerous_count, moderate_count, total_permissions):
        """Calculate numerical risk score (0-100)"""
        score = 0
        score += dangerous_count * 25  # Each dangerous permission adds 25 points
        score += moderate_count * 10   # Each moderate permission adds 10 points
        score += (total_permissions - dangerous_count - moderate_count) * 2  # Safe permissions add 2 points
        
        return min(score, 100)  # Cap at 100
    
    def _get_risk_message(self, risk_level):
        """Get user-friendly message based on risk level"""
        messages = {
            'low': 'This app looks safe! It only requests essential permissions.',
            'medium': 'This app requests some permissions that might be unnecessary. Install with caution.',
            'high': 'Warning! This app requests many sensitive permissions that could be risky.'
        }
        return messages.get(risk_level, 'Unable to determine risk level')
    
    def _generate_details(self, permissions, dangerous_count, moderate_count):
        """Generate detailed analysis"""
        details = {
            'summary': [],
            'dangerous_permissions': [],
            'moderate_permissions': [],
            'safe_permissions': [],
            'recommendations': []
        }
        
        # Categorize permissions
        for perm in permissions:
            perm_name = perm.replace('android.permission.', '')
            
            if perm in self.dangerous_permissions:
                details['dangerous_permissions'].append({
                    'name': perm_name,
                    'description': self._get_permission_description(perm)
                })
            elif perm in self.moderate_permissions:
                details['moderate_permissions'].append({
                    'name': perm_name,
                    'description': self._get_permission_description(perm)
                })
            else:
                details['safe_permissions'].append({
                    'name': perm_name,
                    'description': self._get_permission_description(perm)
                })
        
        # Add summary
        if dangerous_count > 0:
            details['summary'].append(f'Found {dangerous_count} high-risk permission(s)')
        if moderate_count > 0:
            details['summary'].append(f'Found {moderate_count} moderate-risk permission(s)')
        
        # Add recommendations
        if dangerous_count >= 3:
            details['recommendations'].append('Consider finding an alternative app with fewer permission requests')
            details['recommendations'].append('Check if the app is from a trusted developer')
        elif dangerous_count >= 1:
            details['recommendations'].append('Make sure this app is from a trusted source')
            details['recommendations'].append('Review what data the app can access')
        else:
            details['recommendations'].append('App looks safe, but always download from official stores')
        
        return details
    
    def _get_permission_description(self, permission):
        """Get user-friendly description for permission"""
        descriptions = {
            'android.permission.INTERNET': 'Access the internet',
            'android.permission.ACCESS_NETWORK_STATE': 'Check network connection status',
            'android.permission.ACCESS_WIFI_STATE': 'Check WiFi connection status',
            'android.permission.CAMERA': 'Use your camera',
            'android.permission.READ_CONTACTS': 'Read your contacts',
            'android.permission.WRITE_CONTACTS': 'Modify your contacts',
            'android.permission.READ_SMS': 'Read your text messages',
            'android.permission.SEND_SMS': 'Send text messages',
            'android.permission.RECEIVE_SMS': 'Receive text messages',
            'android.permission.READ_CALL_LOG': 'Read your call history',
            'android.permission.WRITE_CALL_LOG': 'Modify your call history',
            'android.permission.CALL_PHONE': 'Make phone calls',
            'android.permission.ACCESS_FINE_LOCATION': 'Access your precise location',
            'android.permission.ACCESS_COARSE_LOCATION': 'Access your approximate location',
            'android.permission.RECORD_AUDIO': 'Record audio using microphone',
            'android.permission.READ_EXTERNAL_STORAGE': 'Read files from storage',
            'android.permission.WRITE_EXTERNAL_STORAGE': 'Write files to storage',
            'android.permission.READ_PHONE_STATE': 'Read phone status and identity',
            'android.permission.GET_ACCOUNTS': 'Access your account information',
            'android.permission.USE_CREDENTIALS': 'Use your account credentials',
            'android.permission.MANAGE_ACCOUNTS': 'Manage your accounts'
        }
        return descriptions.get(permission, 'Unknown permission')
