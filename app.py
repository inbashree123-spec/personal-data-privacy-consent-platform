import os
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps

from flask import Flask, jsonify, render_template, request, session
from pymongo import ASCENDING, DESCENDING, MongoClient, ReturnDocument
from werkzeug.security import check_password_hash, generate_password_hash

MONGO_URI = os.environ.get('MONGO_URI', 'mongodb://localhost:27017/')
MONGO_DB_NAME = os.environ.get('MONGO_DB_NAME', 'privacy_guard_db')
MONGO_CLIENT = None
MONGO_DB = None
TRACK_WINDOW = timedelta(hours=1)
TRACK_THRESHOLD = 5
APP_TIMEZONE = timezone(timedelta(hours=5, minutes=30))
SHOP_ADMIN_TRACK_THRESHOLD = 7
SHOP_ADMIN_ALERT_KIND = 'shop_admin_threshold_alert'
SHOP_ADMIN_SOURCE = 'SHOPEASE admin dashboard'
SMTP_HOST = os.environ.get('SMTP_HOST', 'smtp.gmail.com').strip()
SMTP_PORT = int(os.environ.get('SMTP_PORT', '587'))
SMTP_USER = os.environ.get('SMTP_USER', '').strip()
SMTP_PASSWORD = ''.join(os.environ.get('SMTP_PASSWORD', '').split())
SMTP_FROM = os.environ.get('SMTP_FROM', SMTP_USER or 'privacyguard@localhost').strip()
SMTP_USE_TLS = os.environ.get('SMTP_USE_TLS', '1').strip().lower() not in ('0', 'false', 'no')
SHOP_NAME = 'SHOPEASE'
SHOP_SLUG = 'shopease'
LEGACY_SHOP_SLUG = 'shopeasy'
SHOP_ROUTE = '/shopease'
PERMISSIONS = {
    'location': {'label': 'Location', 'description': 'Delivery-zone validation and premium dispatch routing.'},
    'camera': {'label': 'Camera', 'description': 'AR previews, return verification, and package proof capture.'},
    'microphone': {'label': 'Microphone', 'description': 'Voice search, concierge support, and hands-free commands.'},
    'email': {'label': 'Email Alerts', 'description': 'Order updates, security notices, and compliance reminders.'},
    'shopping_preferences': {'label': 'Shopping Preferences', 'description': 'Curated luxury recommendations and repeat-order insights.'},
}
REQUEST_FLOW = ['location', 'camera', 'microphone']
PRODUCTS = [
    ('Imperial Velvet Sofa', 149900, 'Residence', '#c79a46', 'Hand-finished velvet seating tailored for statement living rooms.'),
    ('Sapphire Gold Watch', 88900, 'Accessories', '#7fb0ff', 'A sapphire crystal timepiece for premium gifting and events.'),
    ('Royal Travel Trunk', 55900, 'Travel', '#6fe0c7', 'A heritage trunk built for curated wardrobe storage.'),
    ('Platinum Speaker Globe', 44900, 'Audio', '#f6d07c', 'Immersive room audio wrapped in polished platinum styling.'),
    ('Marble Tea Cart', 31900, 'Dining', '#d8b4fe', 'A sculpted serving cart made for premium hosting experiences.'),
    ('Regal Candle Vault', 12900, 'Decor', '#ffb48a', 'Luxury fragrance set designed for boutique hotel ambience.'),
]
USERS = [
    ('Inbashree Suresh', 'inbashree123@gmail.com', 'user123', 'user', 'SHOPEASE customer'),
    ('Rahul Mehta', 'rahul@privacyguard.com', 'user123', 'user', 'SHOPEASE customer'),
    ('Meera Nair', 'meera@privacyguard.com', 'user123', 'user', 'SHOPEASE customer'),
    ('Operations Admin', 'admin@privacyguard.com', 'admin123', 'admin', 'PrivacyGuard command center'),
]
DEFAULTS = {
    'inbashree123@gmail.com': {'location': 'granted', 'camera': 'revoked', 'microphone': 'revoked', 'email': 'granted', 'shopping_preferences': 'granted'},
    'rahul@privacyguard.com': {'location': 'granted', 'camera': 'granted', 'microphone': 'revoked', 'email': 'granted', 'shopping_preferences': 'revoked'},
    'meera@privacyguard.com': {'location': 'revoked', 'camera': 'revoked', 'microphone': 'granted', 'email': 'granted', 'shopping_preferences': 'granted'},
}

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'privacyguard-demo-secret')
app.config['JSON_SORT_KEYS'] = False


def now_iso(moment=None):
    return (moment or datetime.now(timezone.utc)).isoformat(timespec='seconds')


def rolling_window_start(duration, moment=None):
    return now_iso((moment or datetime.now(timezone.utc)) - duration)


def database():
    global MONGO_CLIENT, MONGO_DB
    if MONGO_DB is None:
        MONGO_CLIENT = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
        MONGO_CLIENT.admin.command('ping')
        MONGO_DB = MONGO_CLIENT[MONGO_DB_NAME]
    return MONGO_DB


def collection(name):
    return database()[name]


def clean_document(document):
    if document is None:
        return None
    document = dict(document)
    document.pop('_id', None)
    return document


def find_document(name, query, sort=None):
    return clean_document(collection(name).find_one(query, sort=sort))


def find_documents(name, query=None, sort=None, limit=None):
    cursor = collection(name).find(query or {})
    if sort:
        cursor = cursor.sort(sort)
    if limit:
        cursor = cursor.limit(limit)
    return [clean_document(document) for document in cursor]


def count_documents(name, query=None):
    return collection(name).count_documents(query or {})


def next_id(counter_name):
    document = collection('counters').find_one_and_update(
        {'_id': counter_name},
        {'$inc': {'seq': 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return int(document['seq'])


def insert_document(name, payload):
    document = dict(payload)
    document.setdefault('id', next_id(name))
    collection(name).insert_one(document)
    return document


def update_document(name, query, update, upsert=False):
    collection(name).update_one(query, update, upsert=upsert)


def update_many_documents(name, query, update):
    collection(name).update_many(query, update)


def delete_documents(name, query):
    collection(name).delete_many(query)


def init_db():
    collection('users').create_index([('id', ASCENDING)], unique=True)
    collection('users').create_index([('email', ASCENDING)], unique=True)
    collection('businesses').create_index([('id', ASCENDING)], unique=True)
    collection('businesses').create_index([('slug', ASCENDING)], unique=True)
    collection('products').create_index([('id', ASCENDING)], unique=True)
    collection('permissions').create_index([('id', ASCENDING)], unique=True)
    collection('permissions').create_index([('user_id', ASCENDING), ('business_id', ASCENDING), ('permission_key', ASCENDING)], unique=True)
    collection('access_logs').create_index([('id', ASCENDING)], unique=True)
    collection('access_logs').create_index([('user_id', ASCENDING), ('created_at', DESCENDING)])
    collection('notifications').create_index([('id', ASCENDING)], unique=True)
    collection('notifications').create_index([('user_id', ASCENDING), ('created_at', DESCENDING)])
    collection('emails').create_index([('id', ASCENDING)], unique=True)
    collection('cart_items').create_index([('id', ASCENDING)], unique=True)
    collection('data_snapshots').create_index([('id', ASCENDING)], unique=True)
    collection('data_snapshots').create_index([('user_id', ASCENDING), ('business_id', ASCENDING), ('permission_key', ASCENDING), ('created_at', DESCENDING)])


def shop_metadata():
    return {
        'name': SHOP_NAME,
        'slug': SHOP_SLUG,
        'description': 'Royal-classic commerce storefront connected to PrivacyGuard as a live security layer.',
        'tier': 'Royal Commerce Partner',
        'contact_email': 'support@shopease.demo',
    }


def replace_legacy_branding(value):
    if not isinstance(value, str):
        return value
    return value.replace('ShopEasy', SHOP_NAME).replace('shopeasy', SHOP_SLUG)


def merge_legacy_permissions(current_business_id, legacy_business_id):
    for legacy_permission in find_documents('permissions', {'business_id': legacy_business_id}):
        current_permission = find_document(
            'permissions',
            {
                'user_id': legacy_permission['user_id'],
                'business_id': current_business_id,
                'permission_key': legacy_permission['permission_key'],
            },
        )
        if current_permission is None:
            update_document(
                'permissions',
                {'id': legacy_permission['id']},
                {'$set': {'business_id': current_business_id}},
            )
            continue

        if legacy_permission.get('updated_at', '') > current_permission.get('updated_at', ''):
            update_document(
                'permissions',
                {'id': current_permission['id']},
                {
                    '$set': {
                        'status': legacy_permission['status'],
                        'source': legacy_permission['source'],
                        'updated_at': legacy_permission['updated_at'],
                    }
                },
            )
        delete_documents('permissions', {'id': legacy_permission['id']})


def merge_duplicate_user_permissions(target_user_id, duplicate_user_id):
    for duplicate_permission in find_documents('permissions', {'user_id': duplicate_user_id}):
        target_permission = find_document(
            'permissions',
            {
                'user_id': target_user_id,
                'business_id': duplicate_permission['business_id'],
                'permission_key': duplicate_permission['permission_key'],
            },
        )
        if target_permission is None:
            update_document('permissions', {'id': duplicate_permission['id']}, {'$set': {'user_id': target_user_id}})
            continue

        if duplicate_permission.get('updated_at', '') > target_permission.get('updated_at', ''):
            update_document(
                'permissions',
                {'id': target_permission['id']},
                {
                    '$set': {
                        'status': duplicate_permission['status'],
                        'source': duplicate_permission['source'],
                        'updated_at': duplicate_permission['updated_at'],
                    }
                },
            )
        delete_documents('permissions', {'id': duplicate_permission['id']})


def merge_duplicate_user_records(target_user, duplicate_user, *, name, email, notification_email):
    merge_duplicate_user_permissions(target_user['id'], duplicate_user['id'])
    for collection_name in ['access_logs', 'notifications', 'emails', 'cart_items']:
        update_many_documents(collection_name, {'user_id': duplicate_user['id']}, {'$set': {'user_id': target_user['id']}})
    update_many_documents('emails', {'user_id': target_user['id']}, {'$set': {'recipient': notification_email}})
    delete_documents('users', {'id': duplicate_user['id']})
    update_document(
        'users',
        {'id': target_user['id']},
        {
            '$set': {
                'name': name,
                'email': email,
                'notification_email': notification_email,
                'password_hash': duplicate_user.get('password_hash', target_user.get('password_hash')),
            }
        },
    )


def dedupe_products(current_business_id):
    canonical_by_name = {}
    for product in find_documents('products', {'business_id': current_business_id}, sort=[('id', ASCENDING)]):
        key = (product['name'], product['category'])
        existing = canonical_by_name.get(key)
        if existing is None:
            canonical_by_name[key] = product
            continue

        update_many_documents(
            'cart_items',
            {'product_id': product['id']},
            {
                '$set': {
                    'product_id': existing['id'],
                    'product_name': existing['name'],
                    'price': existing['price'],
                    'business_id': current_business_id,
                }
            },
        )
        delete_documents('products', {'id': product['id']})


def sync_shop_business():
    current = find_document('businesses', {'slug': SHOP_SLUG})
    legacy = find_document('businesses', {'slug': LEGACY_SHOP_SLUG})
    metadata = shop_metadata()

    if current is None and legacy is None:
        insert_document('businesses', {**metadata, 'created_at': now_iso()})
        return find_document('businesses', {'slug': SHOP_SLUG})

    if current is None and legacy is not None:
        update_document('businesses', {'id': legacy['id']}, {'$set': metadata})
        return find_document('businesses', {'id': legacy['id']})

    update_document('businesses', {'id': current['id']}, {'$set': metadata})
    if legacy is not None and legacy['id'] != current['id']:
        merge_legacy_permissions(current['id'], legacy['id'])
        for name in ['products', 'access_logs', 'notifications', 'cart_items']:
            update_many_documents(name, {'business_id': legacy['id']}, {'$set': {'business_id': current['id']}})
        delete_documents('businesses', {'id': legacy['id']})
    dedupe_products(current['id'])
    return find_document('businesses', {'id': current['id']})


def normalize_branding_documents():
    for user in find_documents('users', {'role': 'user'}):
        company_name = replace_legacy_branding(user.get('company_name', ''))
        if company_name != user.get('company_name'):
            update_document('users', {'id': user['id']}, {'$set': {'company_name': company_name}})

    fields_by_collection = {
        'access_logs': ['source', 'details'],
        'notifications': ['title', 'message'],
        'emails': ['subject', 'body'],
    }
    for collection_name, fields in fields_by_collection.items():
        for document in find_documents(collection_name):
            updates = {}
            for field in fields:
                value = document.get(field)
                updated = replace_legacy_branding(value)
                if updated != value:
                    updates[field] = updated
            if updates:
                update_document(collection_name, {'id': document['id']}, {'$set': updates})


def business():
    current_business = find_document('businesses', {'slug': SHOP_SLUG})
    if current_business is None:
        raise RuntimeError(f'{SHOP_NAME} business is missing.')
    return current_business


def business_by_id(business_id):
    return find_document('businesses', {'id': business_id})


def user_by_id(user_id):
    return find_document('users', {'id': user_id})


def user_by_email(email):
    return find_document('users', {'email': email})


def set_permission(user_id, business_id, permission_key, status, source):
    existing = find_document('permissions', {'user_id': user_id, 'business_id': business_id, 'permission_key': permission_key})
    if existing:
        update_document(
            'permissions',
            {'id': existing['id']},
            {'$set': {'status': status, 'source': source, 'updated_at': now_iso()}},
        )
    else:
        insert_document(
            'permissions',
            {
                'user_id': user_id,
                'business_id': business_id,
                'permission_key': permission_key,
                'status': status,
                'source': source,
                'updated_at': now_iso(),
            },
        )


def add_log(user_id, business_id, permission_key, action_type, outcome, source, details, created_at=None, metadata=None):
    payload = {
        'user_id': user_id,
        'business_id': business_id,
        'permission_key': permission_key,
        'action_type': action_type,
        'outcome': outcome,
        'source': source,
        'details': details,
        'created_at': created_at or now_iso(),
    }
    if metadata:
        payload['metadata'] = metadata
    insert_document('access_logs', payload)


def safe_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def compact_text(value, fallback='Unknown'):
    text = str(value or '').strip()
    return text[:120] if text else fallback


def compact_settings(settings, allowed_keys):
    if not isinstance(settings, dict):
        return {}
    return {key: settings[key] for key in allowed_keys if key in settings and settings[key] not in (None, '')}


def sanitize_real_access(permission_key, payload):
    if not isinstance(payload, dict):
        return None
    captured_at = compact_text(payload.get('captured_at'), now_iso())

    if permission_key == 'location':
        coords = payload.get('coords') if isinstance(payload.get('coords'), dict) else payload
        latitude = safe_float(coords.get('latitude'))
        longitude = safe_float(coords.get('longitude'))
        if latitude is None or longitude is None:
            return None
        return {
            'kind': 'location',
            'captured_at': captured_at,
            'latitude': round(latitude, 6),
            'longitude': round(longitude, 6),
            'accuracy_m': safe_float(coords.get('accuracy')),
            'altitude': safe_float(coords.get('altitude')),
            'heading': safe_float(coords.get('heading')),
            'speed': safe_float(coords.get('speed')),
        }

    if permission_key == 'camera':
        return {
            'kind': 'camera',
            'captured_at': captured_at,
            'device_label': compact_text(payload.get('device_label') or payload.get('label'), 'Camera access granted'),
            'settings': compact_settings(payload.get('settings'), ('width', 'height', 'frameRate', 'facingMode')),
        }

    if permission_key == 'microphone':
        return {
            'kind': 'microphone',
            'captured_at': captured_at,
            'device_label': compact_text(payload.get('device_label') or payload.get('label'), 'Microphone access granted'),
            'settings': compact_settings(payload.get('settings'), ('sampleRate', 'sampleSize', 'channelCount', 'echoCancellation', 'noiseSuppression', 'autoGainControl')),
        }

    return None


def add_real_access_snapshot(user_id, business_id, permission_key, product, payload):
    sanitized = sanitize_real_access(permission_key, payload)
    if sanitized is None:
        return None
    return insert_document(
        'data_snapshots',
        {
            'user_id': user_id,
            'business_id': business_id,
            'permission_key': permission_key,
            'product_id': product['id'],
            'product_name': product['name'],
            'payload': sanitized,
            'created_at': now_iso(),
        },
    )


def latest_real_access_snapshot(user_id, business_id, permission_key):
    return find_document(
        'data_snapshots',
        {'user_id': user_id, 'business_id': business_id, 'permission_key': permission_key},
        sort=[('created_at', DESCENDING)],
    )


def describe_real_access_snapshot(snapshot):
    if not snapshot:
        return 'No real browser-granted data has been captured yet.'
    payload = snapshot.get('payload', {})
    kind = payload.get('kind')
    if kind == 'location':
        accuracy = payload.get('accuracy_m')
        accuracy_text = f" with about {round(accuracy)}m accuracy" if isinstance(accuracy, (int, float)) else ''
        return f"Real location coordinates {payload.get('latitude')}, {payload.get('longitude')}{accuracy_text}."
    if kind == 'camera':
        settings = payload.get('settings') or {}
        size = f" ({settings.get('width')}x{settings.get('height')})" if settings.get('width') and settings.get('height') else ''
        return f"Real camera permission verified from {payload.get('device_label', 'camera')}{size}."
    if kind == 'microphone':
        settings = payload.get('settings') or {}
        sample_rate = f" at {settings.get('sampleRate')}Hz" if settings.get('sampleRate') else ''
        return f"Real microphone permission verified from {payload.get('device_label', 'microphone')}{sample_rate}."
    return 'Real browser-granted data is available.'


def email_delivery_configured():
    return bool(SMTP_HOST and SMTP_USER and SMTP_PASSWORD and SMTP_FROM)


def notification_email_for_user(user):
    return user.get('notification_email') or user['email']


def friendly_delivery_error(error_text):
    error_lower = error_text.lower()
    if any(
        phrase in error_lower
        for phrase in (
            'username and password not accepted',
            'authentication unsuccessful',
            'application-specific password required',
            'authentication failed',
            'badcredentials',
        )
    ):
        return 'Gmail rejected the sender login. Use a real Google App Password for the sender Gmail account, not a normal password or a self-made 16-character text.'
    if 'timed out' in error_lower:
        return 'The SMTP connection timed out while trying to reach Gmail. Please check your internet connection and try again.'
    return error_text


def deliver_email(recipient, subject, body):
    if not email_delivery_configured():
        return 'generated', None
    message = EmailMessage()
    message['Subject'] = subject
    message['From'] = SMTP_FROM
    message['To'] = recipient
    message.set_content(body)
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
            if SMTP_USE_TLS:
                server.starttls()
            if SMTP_USER:
                server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(message)
    except Exception as error:
        return 'delivery_failed', friendly_delivery_error(str(error))
    return 'sent', None


def add_email(user_id, recipient, subject, body, status='generated', created_at=None, deliver=True):
    email_status = status
    delivery_error = None
    if deliver and status == 'generated':
        email_status, delivery_error = deliver_email(recipient, subject, body)
    email = insert_document(
        'emails',
        {
            'user_id': user_id,
            'recipient': recipient,
            'subject': subject,
            'body': body,
            'status': email_status,
            'delivery_error': delivery_error,
            'created_at': created_at or now_iso(),
        },
    )
    return email['id']


def normalize_pending_email(email_record, current_user):
    recipient = notification_email_for_user(current_user)
    body = email_record['body'].replace('Ananya Rao', current_user['name']).replace('ananya@privacyguard.com', current_user['email'])
    body = body.replace(f"Account: {current_user['email']}", f"Account: {recipient}")
    subject = email_record['subject'].replace('Ananya Rao', current_user['name'])
    return {'recipient': recipient, 'subject': subject, 'body': body}


def retry_pending_emails(user_id, limit=20):
    if not email_delivery_configured():
        return 0
    current_user = user_by_id(user_id)
    if current_user is None:
        return 0
    pending_emails = find_documents('emails', {'user_id': user_id, 'status': 'generated'}, sort=[('created_at', ASCENDING)], limit=limit)
    synced = 0
    for email_record in pending_emails:
        normalized = normalize_pending_email(email_record, current_user)
        status, delivery_error = deliver_email(normalized['recipient'], normalized['subject'], normalized['body'])
        update_document(
            'emails',
            {'id': email_record['id']},
            {
                '$set': {
                    'recipient': normalized['recipient'],
                    'subject': normalized['subject'],
                    'body': normalized['body'],
                    'status': status,
                    'delivery_error': delivery_error,
                }
            },
        )
        if status == 'sent':
            synced += 1
    return synced


def serialize_user(row):
    return {
        'id': row['id'],
        'name': row['name'],
        'email': row['email'],
        'notification_email': notification_email_for_user(row),
        'role': row['role'],
        'company_name': row['company_name'],
    }


def serialize_business(row, protection_score=None):
    payload = {
        'id': row['id'],
        'name': row['name'],
        'slug': row['slug'],
        'description': row['description'],
        'tier': row['tier'],
        'contact_email': row['contact_email'],
        'launch_path': SHOP_ROUTE,
    }
    if protection_score is not None:
        payload['protection_score'] = protection_score
    return payload


def serialize_product(row):
    return {
        'id': row['id'],
        'name': row['name'],
        'price': row['price'],
        'category': row['category'],
        'accent': row['accent'],
        'description': row['description'],
        'required_permissions': REQUEST_FLOW,
    }


def serialize_cart_item(row):
    return {
        'id': row['id'],
        'product_id': row['product_id'],
        'product_name': row['product_name'],
        'price': row['price'],
        'created_at': row['created_at'],
    }


def serialize_alert(row):
    if row is None:
        return None
    return {
        'id': row['id'],
        'title': row['title'],
        'message': row['message'],
        'created_at': row['created_at'],
        'kind': row.get('kind'),
        'permission_key': row.get('permission_key'),
    }


def latest_user_alert(user_id, kinds=None):
    query = {'user_id': user_id}
    if kinds:
        query['kind'] = {'$in': list(kinds)}
    return find_document('notifications', query, sort=[('created_at', DESCENDING)])


def permission_rows(user_id, business_id):
    rows = find_documents('permissions', {'user_id': user_id, 'business_id': business_id}, sort=[('permission_key', ASCENDING)])
    window_start = now_iso(datetime.now(timezone.utc) - TRACK_WINDOW)
    items = []
    for row in rows:
        key = row['permission_key']
        items.append(
            {
                'key': key,
                'label': PERMISSIONS[key]['label'],
                'description': PERMISSIONS[key]['description'],
                'status': row['status'],
                'source': row['source'],
                'updated_at': row['updated_at'],
                'tracked_last_hour': count_documents(
                    'access_logs',
                    {
                        'user_id': user_id,
                        'business_id': business_id,
                        'permission_key': key,
                        'action_type': {'$in': ['tracking_event', 'admin_data_access']},
                        'outcome': 'tracked',
                        'created_at': {'$gte': window_start},
                    },
                ),
                'blocked_last_hour': count_documents(
                    'access_logs',
                    {
                        'user_id': user_id,
                        'business_id': business_id,
                        'permission_key': key,
                        'action_type': {'$in': ['tracking_event', 'admin_data_access']},
                        'outcome': 'blocked',
                        'created_at': {'$gte': window_start},
                    },
                ),
            }
        )
    return items


def maybe_alert(user_id, business_id, permission_key):
    window_start = now_iso(datetime.now(timezone.utc) - TRACK_WINDOW)
    tracked_count = count_documents(
        'access_logs',
        {
            'user_id': user_id,
            'business_id': business_id,
            'permission_key': permission_key,
            'action_type': 'tracking_event',
            'outcome': 'tracked',
            'created_at': {'$gte': window_start},
        },
    )
    if tracked_count < TRACK_THRESHOLD:
        return None

    recent_notification = find_document(
        'notifications',
        {
            'user_id': user_id,
            'business_id': business_id,
            'permission_key': permission_key,
            'kind': 'threshold_alert',
            'created_at': {'$gte': window_start},
        },
        sort=[('created_at', DESCENDING)],
    )
    if recent_notification:
        return None

    current_user = user_by_id(user_id)
    current_business = business_by_id(business_id)
    label = PERMISSIONS[permission_key]['label']
    recipient = notification_email_for_user(current_user)
    subject = f"PrivacyGuard alert: frequent {label.lower()} tracking"
    body = (
        f"Hello {current_user['name']},\n\n"
        f"PrivacyGuard detected {tracked_count} {label.lower()} tracking events from {current_business['name']} within the last hour.\n\n"
        f"Account: {recipient}\n"
        f"Website: {current_business['name']}\n"
        f"Permission: {label}\n\n"
        "Regards,\nPrivacyGuard"
    )
    email_id = add_email(user_id, recipient, subject, body)
    title = f"Repeated {label.lower()} tracking detected"
    message = f"{current_business['name']} requested {label.lower()} data {tracked_count} times inside one hour. An alert was saved and an email draft was generated."
    insert_document(
        'notifications',
        {
            'user_id': user_id,
            'business_id': business_id,
            'permission_key': permission_key,
            'kind': 'threshold_alert',
            'title': title,
            'message': message,
            'email_id': email_id,
            'created_at': now_iso(),
        },
    )
    return {'title': title, 'message': message}


def shop_admin_usage_count(user_id, business_id, permission_key, outcome=None):
    query = {
        'user_id': user_id,
        'business_id': business_id,
        'permission_key': permission_key,
        'action_type': 'admin_data_access',
        'source': SHOP_ADMIN_SOURCE,
        'created_at': {'$gte': rolling_window_start(TRACK_WINDOW)},
    }
    if outcome:
        query['outcome'] = outcome
    return count_documents('access_logs', query)


def maybe_shop_admin_hourly_alert(user_id, business_id, permission_key):
    tracked_count = shop_admin_usage_count(user_id, business_id, permission_key, outcome='tracked')
    if tracked_count < SHOP_ADMIN_TRACK_THRESHOLD:
        return None

    window_start = rolling_window_start(TRACK_WINDOW)
    threshold_batch = tracked_count // SHOP_ADMIN_TRACK_THRESHOLD
    existing_alert_count = count_documents(
        'notifications',
        {
            'user_id': user_id,
            'business_id': business_id,
            'permission_key': permission_key,
            'kind': SHOP_ADMIN_ALERT_KIND,
            'created_at': {'$gte': window_start},
        },
    )
    if existing_alert_count >= threshold_batch:
        return None

    current_user = user_by_id(user_id)
    current_business = business_by_id(business_id)
    label = PERMISSIONS[permission_key]['label']
    recipient = notification_email_for_user(current_user)
    subject = f"PrivacyGuard alert: SHOPEASE admin crossed the hourly {label.lower()} threshold"
    body = (
        f"Hello {current_user['name']},\n\n"
        f"SHOPEASE admin used your {label.lower()} access {tracked_count} times within the last hour.\n"
        f"PrivacyGuard generated alert batch {threshold_batch} for this 1-hour limit and saved it in your dashboard.\n\n"
        f"Account: {recipient}\n"
        f"Website: {current_business['name']}\n"
        f"Permission: {label}\n"
        f"Hourly threshold: {SHOP_ADMIN_TRACK_THRESHOLD}\n\n"
        "Regards,\nPrivacyGuard"
    )
    email_id = add_email(user_id, recipient, subject, body)
    title = f"{label} threshold reached in SHOPEASE admin"
    message = (
        f"SHOPEASE admin used {label.lower()} access {tracked_count} times in one hour for {current_user['name']}. "
        f"Threshold batch {threshold_batch} was reached, so PrivacyGuard saved a notification and generated an email."
    )
    notification = insert_document(
        'notifications',
        {
            'user_id': user_id,
            'business_id': business_id,
            'permission_key': permission_key,
            'kind': SHOP_ADMIN_ALERT_KIND,
            'title': title,
            'message': message,
            'threshold_batch': threshold_batch,
            'email_id': email_id,
            'created_at': now_iso(),
        },
    )
    return serialize_alert(notification)


def admin_action_verb(permission_key):
    if permission_key == 'location':
        return 'tracked address'
    if permission_key == 'camera':
        return 'used camera access'
    if permission_key == 'microphone':
        return 'used mic access'
    return f"used {PERMISSIONS[permission_key]['label'].lower()} access"


def add_usage_notification(user_id, business_id, permission_key, product_name):
    current_user = user_by_id(user_id)
    current_business = business_by_id(business_id)
    permission_label = PERMISSIONS[permission_key]['label']
    recipient = notification_email_for_user(current_user)
    title = f"{permission_label} access used by {current_business['name']}"
    message = f"{current_business['name']} used {permission_label.lower()} access while processing {product_name}. PrivacyGuard saved the event and generated an email notice."
    subject = f"PrivacyGuard activity: {permission_label} access used in {current_business['name']}"
    body = (
        f"Hello {current_user['name']},\n\n"
        f"{current_business['name']} used your {permission_label.lower()} access while processing {product_name}.\n"
        "This activity was recorded by PrivacyGuard.\n\n"
        f"Account: {recipient}\n"
        f"Website: {current_business['name']}\n"
        f"Permission: {permission_label}\n\n"
        "Regards,\nPrivacyGuard"
    )
    email_id = add_email(user_id, recipient, subject, body)
    insert_document(
        'notifications',
        {
            'user_id': user_id,
            'business_id': business_id,
            'permission_key': permission_key,
            'kind': 'activity_notice',
            'title': title,
            'message': message,
            'email_id': email_id,
            'created_at': now_iso(),
        },
    )
    return {'title': title, 'message': message}


def history_title(row, business_name):
    label = PERMISSIONS.get(row['permission_key'], {'label': row['permission_key'].title()})['label']
    if row['action_type'] == 'consent_change':
        return f"{label} permission {row['outcome']}"
    if row['action_type'] == 'admin_data_access':
        return f"{business_name} admin used {label}"
    if row['outcome'] == 'tracked':
        return f"{business_name} tracked {label}"
    if row['outcome'] == 'blocked':
        return f"{business_name} blocked from {label}"
    return f"{label} activity recorded"


def storefront_payload(user_id):
    current_user = user_by_id(user_id)
    current_business = business()
    permissions = permission_rows(user_id, current_business['id'])
    cart_items = find_documents('cart_items', {'user_id': user_id}, sort=[('created_at', DESCENDING)], limit=6)
    products = find_documents('products', {'business_id': current_business['id']}, sort=[('id', ASCENDING)])
    permission_map = {item['key']: item['status'] for item in permissions}
    recent_notification = latest_user_alert(user_id, kinds=(SHOP_ADMIN_ALERT_KIND,))
    return {
        'user': serialize_user(current_user),
        'business': serialize_business(current_business),
        'permissions': permissions,
        'permission_map': permission_map,
        'products': [serialize_product(row) for row in products],
        'cart_items': [serialize_cart_item(row) for row in cart_items],
        'request_flow': [{'key': key, 'label': PERMISSIONS[key]['label'], 'description': PERMISSIONS[key]['description']} for key in REQUEST_FLOW],
        'alert_threshold': TRACK_THRESHOLD,
        'sync_timestamp': now_iso(),
        'latest_alert': serialize_alert(recent_notification),
    }


def shopease_admin_payload(admin_id):
    current_admin = user_by_id(admin_id)
    current_business = business()
    window_start = rolling_window_start(TRACK_WINDOW)
    customers = []
    for customer in find_documents('users', {'role': 'user'}, sort=[('created_at', ASCENDING)]):
        permissions = permission_rows(customer['id'], current_business['id'])
        permission_actions = []
        for permission in permissions:
            if permission['key'] not in REQUEST_FLOW:
                continue
            latest_snapshot = latest_real_access_snapshot(customer['id'], current_business['id'], permission['key'])
            permission_actions.append(
                {
                    'key': permission['key'],
                    'label': permission['label'],
                    'status': permission['status'],
                    'updated_at': permission['updated_at'],
                    'used_last_hour': shop_admin_usage_count(customer['id'], current_business['id'], permission['key'], outcome='tracked'),
                    'blocked_last_hour': shop_admin_usage_count(customer['id'], current_business['id'], permission['key'], outcome='blocked'),
                    'data_ready': latest_snapshot is not None,
                    'latest_data_at': latest_snapshot['created_at'] if latest_snapshot else None,
                    'latest_data_summary': describe_real_access_snapshot(latest_snapshot),
                }
            )
        latest_alert = find_document(
            'notifications',
            {
                'user_id': customer['id'],
                'business_id': current_business['id'],
                'kind': SHOP_ADMIN_ALERT_KIND,
            },
            sort=[('created_at', DESCENDING)],
        )
        customers.append(
            {
                'id': customer['id'],
                'name': customer['name'],
                'email': customer['email'],
                'notification_email': notification_email_for_user(customer),
                'permission_actions': permission_actions,
                'latest_alert': serialize_alert(latest_alert),
            }
        )

    recent_events = find_documents(
        'access_logs',
        {'action_type': 'admin_data_access', 'source': SHOP_ADMIN_SOURCE},
        sort=[('created_at', DESCENDING)],
        limit=12,
    )
    latest_alert = find_document(
        'notifications',
        {'kind': SHOP_ADMIN_ALERT_KIND, 'business_id': current_business['id']},
        sort=[('created_at', DESCENDING)],
    )
    users_by_id = {row['id']: row for row in find_documents('users')}
    return {
        'admin': serialize_user(current_admin),
        'business': {
            **serialize_business(current_business),
            'threshold_limit': SHOP_ADMIN_TRACK_THRESHOLD,
            'window_label': '7 tracked uses in one hour',
        },
        'metrics': {
            'customers': len(customers),
            'actions_last_hour': count_documents(
                'access_logs',
                {
                    'action_type': 'admin_data_access',
                    'source': SHOP_ADMIN_SOURCE,
                    'created_at': {'$gte': window_start},
                },
            ),
            'alerts_last_hour': count_documents(
                'notifications',
                {
                    'kind': SHOP_ADMIN_ALERT_KIND,
                    'business_id': current_business['id'],
                    'created_at': {'$gte': window_start},
                },
            ),
        },
        'admin_profile': {
            'name': current_admin['name'],
            'email': current_admin['email'],
            'role': 'SHOPEASE admin operator',
            'responsibility': 'Manual premium review, controlled access requests, and customer privacy escalation.',
        },
        'detail_cards': [
            {
                'title': 'Managed data types',
                'value': 'Location, Camera, Microphone',
                'note': 'Each admin button retrieves the latest browser-granted data captured from the customer SHOPEASE flow.',
            },
            {
                'title': 'Hourly threshold rule',
                'value': f'{SHOP_ADMIN_TRACK_THRESHOLD} tracked uses in 1 hour',
                'note': 'Only admin retrieval actions count toward the threshold. Every batch of 7 tracked uses in the rolling 1-hour window creates a new alert and email.',
            },
            {
                'title': 'Alert handling',
                'value': 'Closable admin notice',
                'note': 'When each threshold batch is breached, PrivacyGuard saves the alert, shows the notification, and generates the email.',
            },
            {
                'title': 'Business contact',
                'value': current_business['contact_email'],
                'note': 'Luxury storefront support and privacy escalation contact for the connected business.',
            },
        ],
        'customers': customers,
        'recent_events': [
            {
                'id': row['id'],
                'customer_name': users_by_id.get(row['user_id'], {}).get('name', 'Unknown user'),
                'customer_email': users_by_id.get(row['user_id'], {}).get('email', 'unknown@example.com'),
                'permission_label': PERMISSIONS[row['permission_key']]['label'],
                'outcome': row['outcome'],
                'details': row['details'],
                'created_at': row['created_at'],
            }
            for row in recent_events
        ],
        'latest_alert': serialize_alert(latest_alert),
        'sync_timestamp': now_iso(),
    }


def user_dashboard_payload(user_id):
    current_user = user_by_id(user_id)
    current_business = business()
    permissions = permission_rows(user_id, current_business['id'])
    history = find_documents('access_logs', {'user_id': user_id}, sort=[('created_at', DESCENDING)], limit=12)
    notifications = find_documents('notifications', {'user_id': user_id}, sort=[('created_at', DESCENDING)], limit=8)
    emails = find_documents('emails', {'user_id': user_id}, sort=[('created_at', DESCENDING)], limit=5)
    cart_items = find_documents('cart_items', {'user_id': user_id}, sort=[('created_at', DESCENDING)], limit=6)
    granted = sum(1 for item in permissions if item['status'] == 'granted')
    protection_score = int((granted / max(len(permissions), 1)) * 100)
    return {
        'user': serialize_user(current_user),
        'business': serialize_business(current_business, protection_score=protection_score),
        'metrics': {
            'monitored_permissions': len(permissions),
            'granted_permissions': granted,
            'tracking_events': count_documents('access_logs', {'user_id': user_id, 'action_type': {'$in': ['tracking_event', 'admin_data_access']}}),
            'notifications': len(notifications),
            'cart_items': count_documents('cart_items', {'user_id': user_id}),
        },
        'permissions': permissions,
        'history': [
            {
                'id': row['id'],
                'title': history_title(row, current_business['name']),
                'details': row['details'],
                'source': row['source'],
                'created_at': row['created_at'],
                'tone': 'critical' if row['outcome'] in ('blocked', 'revoked') else 'notice',
            }
            for row in history
        ],
        'notifications': [
            {
                'id': row['id'],
                'title': row['title'],
                'message': row['message'],
                'created_at': row['created_at'],
                'tone': 'critical' if row.get('kind') in ('threshold_alert', SHOP_ADMIN_ALERT_KIND) else 'notice',
            }
            for row in notifications
        ],
        'emails': [
            {
                'id': row['id'],
                'recipient': row['recipient'],
                'subject': row['subject'],
                'body': row['body'],
                'status': row['status'],
                'delivery_error': row.get('delivery_error'),
                'created_at': row['created_at'],
            }
            for row in emails
        ],
        'email_settings': {
            'notification_email': notification_email_for_user(current_user),
            'delivery_active': email_delivery_configured(),
            'delivery_note': (
                'Real email sending is active. New usage notices and alerts will be sent to your inbox.'
                if email_delivery_configured()
                else 'SMTP sender is not configured yet. PrivacyGuard will still save each email record inside this dashboard. To send to Gmail, set SMTP_USER, SMTP_PASSWORD, and SMTP_FROM for a Gmail sender account with a real Google App Password. Emails created before SMTP is configured are not resent automatically.'
            ),
        },
        'cart_items': [serialize_cart_item(row) for row in cart_items],
        'storefront': {
            'name': current_business['name'],
            'launch_path': SHOP_ROUTE,
            'tagline': 'Royal-classic storefront linked live to your privacy controls.',
            'sync_note': 'Changes in PrivacyGuard and SHOPEASE sync instantly across open tabs.',
            'permission_map': {item['key']: item['status'] for item in permissions},
        },
    }


def admin_dashboard_payload():
    current_business = business()
    all_businesses = {row['id']: row for row in find_documents('businesses')}
    all_users = {row['id']: row for row in find_documents('users')}
    customers = []
    for customer in find_documents('users', {'role': 'user'}, sort=[('created_at', ASCENDING)]):
        permissions = permission_rows(customer['id'], current_business['id'])
        last_activity = find_document('access_logs', {'user_id': customer['id']}, sort=[('created_at', DESCENDING)])
        customers.append(
            {
                **serialize_user(customer),
                'website': current_business['name'],
                'granted_permissions': sum(1 for item in permissions if item['status'] == 'granted'),
                'revoked_permissions': sum(1 for item in permissions if item['status'] == 'revoked'),
                'alerts': count_documents('notifications', {'user_id': customer['id'], 'kind': {'$in': ['threshold_alert', SHOP_ADMIN_ALERT_KIND]}}),
                'last_activity': last_activity['created_at'] if last_activity else None,
                'permissions': permissions,
            }
        )

    recent_events = find_documents('access_logs', sort=[('created_at', DESCENDING)], limit=15)
    notifications = find_documents('notifications', {'kind': {'$in': ['threshold_alert', SHOP_ADMIN_ALERT_KIND]}}, sort=[('created_at', DESCENDING)], limit=8)
    return {
        'portfolio': {
            'connected_businesses': count_documents('businesses'),
            'protected_customers': len(customers),
            'tracking_events': count_documents('access_logs', {'action_type': 'tracking_event'}),
            'active_alerts': count_documents('notifications', {'kind': {'$in': ['threshold_alert', SHOP_ADMIN_ALERT_KIND]}}),
        },
        'businesses': [
            {
                'name': current_business['name'],
                'tier': current_business['tier'],
                'description': current_business['description'],
                'protected_customers': len(customers),
                'permission_matrix': len(PERMISSIONS),
                'contact_email': current_business['contact_email'],
            }
        ],
        'customers': customers,
        'recent_events': [
            {
                'id': row['id'],
                'user_name': all_users.get(row['user_id'], {}).get('name', 'Unknown user'),
                'user_email': all_users.get(row['user_id'], {}).get('email', 'unknown@example.com'),
                'business_name': all_businesses.get(row['business_id'], {}).get('name', 'Unknown business'),
                'permission_label': PERMISSIONS[row['permission_key']]['label'],
                'outcome': row['outcome'],
                'details': row['details'],
                'source': row['source'],
                'created_at': row['created_at'],
            }
            for row in recent_events
        ],
        'notifications': [
            {
                'id': row['id'],
                'title': row['title'],
                'message': row['message'],
                'user_email': all_users.get(row['user_id'], {}).get('email', 'unknown@example.com'),
                'created_at': row['created_at'],
                'tone': 'critical' if row.get('kind') in ('threshold_alert', SHOP_ADMIN_ALERT_KIND) else 'notice',
            }
            for row in notifications
        ],
    }


def shopease_admin_account():
    admin_user = find_document('users', {'role': 'admin'}, sort=[('id', ASCENDING)])
    if admin_user is None:
        raise RuntimeError('SHOPEASE admin account is missing.')
    return admin_user


def auth(role=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user_id = session.get('user_id')
            current_role = session.get('role')
            if not user_id or not current_role:
                return jsonify({'error': 'Authentication required.'}), 401
            current_user = user_by_id(user_id)
            if current_user is None:
                session.clear()
                return jsonify({'error': 'Session expired.'}), 401
            if role and current_role != role:
                return jsonify({'error': 'You do not have permission for this action.'}), 403
            return view(current_user, *args, **kwargs)

        return wrapped

    return decorator


def auth_shopease_admin(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get('user_id')
        current_role = session.get('role')
        if not user_id or not current_role:
            return jsonify({'error': 'Authentication required.'}), 401
        current_user = user_by_id(user_id)
        if current_user is None:
            session.clear()
            return jsonify({'error': 'Session expired.'}), 401

        if current_role == 'admin':
            return view(current_user, *args, **kwargs)

        if current_role == 'user' and session.get('shopease_admin_unlocked'):
            return view(shopease_admin_account(), *args, **kwargs)

        return jsonify({'error': 'SHOPEASE admin password is required.'}), 403

    return wrapped


def validate_permission(key):
    if key not in PERMISSIONS:
        raise ValueError('Unknown permission.')
    return key


def validate_status(status):
    if status not in ('granted', 'revoked'):
        raise ValueError('Status must be granted or revoked.')
    return status


def validate_email_address(value):
    email = str(value or '').strip().lower()
    if '@' not in email or '.' not in email.split('@')[-1]:
        raise ValueError('Enter a valid email address.')
    return email


def seed():
    shop_id = sync_shop_business()['id']
    legacy_primary = find_document('users', {'email': 'ananya@privacyguard.com'})
    current_primary = find_document('users', {'email': 'inbashree123@gmail.com'})
    if legacy_primary and current_primary and legacy_primary['id'] != current_primary['id']:
        merge_duplicate_user_records(
            legacy_primary,
            current_primary,
            name='Inbashree Suresh',
            email='inbashree123@gmail.com',
            notification_email='inbashree123@gmail.com',
        )
    elif legacy_primary and not current_primary:
        update_document(
            'users',
            {'id': legacy_primary['id']},
            {'$set': {'name': 'Inbashree Suresh', 'email': 'inbashree123@gmail.com', 'notification_email': 'inbashree123@gmail.com'}},
        )
        update_many_documents('emails', {'user_id': legacy_primary['id']}, {'$set': {'recipient': 'inbashree123@gmail.com'}})

    for name, email, password, role, company in USERS:
        existing = find_document('users', {'email': email})
        if not existing:
            insert_document(
                'users',
                {
                    'name': name,
                    'email': email,
                    'notification_email': email,
                    'password_hash': generate_password_hash(password),
                    'role': role,
                    'company_name': company,
                    'created_at': now_iso(),
                },
            )
        elif not existing.get('notification_email'):
            update_document('users', {'id': existing['id']}, {'$set': {'notification_email': existing['email']}})

    if count_documents('products', {'business_id': shop_id}) == 0:
        for name, price, category, accent, description in PRODUCTS:
            insert_document(
                'products',
                {
                    'business_id': shop_id,
                    'name': name,
                    'price': price,
                    'category': category,
                    'accent': accent,
                    'description': description,
                },
            )

    for customer in find_documents('users', {'role': 'user'}):
        defaults = DEFAULTS.get(customer['email'], {})
        for key in PERMISSIONS:
            if not find_document('permissions', {'user_id': customer['id'], 'business_id': shop_id, 'permission_key': key}):
                set_permission(customer['id'], shop_id, key, defaults.get(key, 'revoked'), 'seed')

    if count_documents('access_logs') == 0:
        samples = [
            ('inbashree123@gmail.com', 'location', 'tracking_event', 'tracked', 'SHOPEASE logistics engine', 'Location was used for royal dispatch and delivery-zone validation.', 38),
            ('inbashree123@gmail.com', 'location', 'tracking_event', 'tracked', 'SHOPEASE logistics engine', 'Location was used again for concierge courier route verification.', 14),
            ('inbashree123@gmail.com', 'camera', 'tracking_event', 'blocked', 'SHOPEASE style studio', 'Camera request was denied for a luxury room-visualisation session.', 52),
            ('rahul@privacyguard.com', 'camera', 'tracking_event', 'tracked', 'SHOPEASE style studio', 'Camera was used to scan wrist size for a royal watch recommendation.', 58),
            ('rahul@privacyguard.com', 'camera', 'tracking_event', 'tracked', 'SHOPEASE style studio', 'Camera was used again during a premium accessories fitting session.', 41),
            ('rahul@privacyguard.com', 'camera', 'tracking_event', 'tracked', 'SHOPEASE style studio', 'Camera was used during a royal preview confirmation for a premium watch order.', 30),
            ('rahul@privacyguard.com', 'camera', 'tracking_event', 'tracked', 'SHOPEASE style studio', 'Camera was used for luxury packaging verification before checkout.', 24),
            ('rahul@privacyguard.com', 'camera', 'tracking_event', 'tracked', 'SHOPEASE style studio', 'Camera was used for a final fit confirmation before checkout.', 16),
            ('meera@privacyguard.com', 'microphone', 'tracking_event', 'tracked', 'SHOPEASE concierge desk', 'Microphone captured a voice order for premium support.', 190),
        ]
        for email, key, action, outcome, source, details, minutes_ago in samples:
            current_user = user_by_email(email)
            add_log(current_user['id'], shop_id, key, action, outcome, source, details, now_iso(datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)))

    if count_documents('notifications') == 0:
        rahul = user_by_email('rahul@privacyguard.com')
        email_id = add_email(
            rahul['id'],
            notification_email_for_user(rahul),
            'PrivacyGuard alert: repeated camera tracking detected',
            'Hello Rahul,\n\nPrivacyGuard detected 5 camera tracking requests from SHOPEASE within the last hour.\n\nRegards,\nPrivacyGuard',
            created_at=now_iso(datetime.now(timezone.utc) - timedelta(minutes=10)),
            deliver=False,
        )
        insert_document(
            'notifications',
            {
                'user_id': rahul['id'],
                'business_id': shop_id,
                'permission_key': 'camera',
                'kind': 'threshold_alert',
                'title': 'Repeated camera tracking detected',
                'message': 'SHOPEASE requested camera access 5 times inside one hour. An email notice was generated for Rahul.',
                'email_id': email_id,
                'created_at': now_iso(datetime.now(timezone.utc) - timedelta(minutes=10)),
            },
        )

    if count_documents('cart_items') == 0:
        inbashree = user_by_email('inbashree123@gmail.com')
        product = find_document('products', {'business_id': shop_id}, sort=[('id', ASCENDING)])
        insert_document(
            'cart_items',
            {
                'user_id': inbashree['id'],
                'business_id': shop_id,
                'product_id': product['id'],
                'product_name': product['name'],
                'price': product['price'],
                'created_at': now_iso(),
            },
        )

    normalize_branding_documents()


def demo_credentials():
    return {'user': {'email': 'inbashree123@gmail.com', 'password': 'user123'}, 'admin': {'email': 'admin@privacyguard.com', 'password': 'admin123'}}


@app.route('/')
def index():
    return render_template('index.html')


@app.route(SHOP_ROUTE)
def shopease():
    return render_template('shopease.html')


@app.get('/api/session')
def session_status():
    user_id = session.get('user_id')
    role = session.get('role')
    if not user_id or not role:
        return jsonify({'authenticated': False, 'demo_credentials': demo_credentials()})
    current_user = user_by_id(user_id)
    if current_user is None:
        session.clear()
        return jsonify({'authenticated': False, 'demo_credentials': demo_credentials()})
    return jsonify(
        {
            'authenticated': True,
            'user': serialize_user(current_user),
            'demo_credentials': demo_credentials(),
            'shopease_admin_unlocked': bool(session.get('shopease_admin_unlocked')),
        }
    )


@app.post('/api/login')
def login():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get('email', '')).strip().lower()
    password = str(payload.get('password', '')).strip()
    role = str(payload.get('role', '')).strip().lower()
    if not email or not password or role not in ('user', 'admin'):
        return jsonify({'error': 'Email, password, and role are required.'}), 400
    current_user = find_document('users', {'email': email, 'role': role})
    if current_user is None or not check_password_hash(current_user['password_hash'], password):
        return jsonify({'error': 'Invalid login credentials.'}), 401
    session.clear()
    session['user_id'] = current_user['id']
    session['role'] = current_user['role']
    session['shopease_admin_unlocked'] = current_user['role'] == 'admin'
    return jsonify(
        {
            'message': 'Login successful.',
            'user': serialize_user(current_user),
            'shopease_admin_unlocked': bool(session.get('shopease_admin_unlocked')),
        }
    )


@app.post('/api/logout')
def logout():
    session.clear()
    return jsonify({'message': 'Logged out successfully.'})


@app.get('/api/user/dashboard')
@auth('user')
def user_dashboard(current_user):
    return jsonify(user_dashboard_payload(current_user['id']))


@app.get('/api/shopease/storefront')
@auth('user')
def shopease_storefront(current_user):
    return jsonify(storefront_payload(current_user['id']))


@app.get('/api/shopease/admin/dashboard')
@app.get('/api/shopeasy/admin/dashboard')
@auth_shopease_admin
def shopease_admin_dashboard(current_user):
    return jsonify(shopease_admin_payload(current_user['id']))


@app.post('/api/shopease/admin/unlock')
@app.post('/api/shopeasy/admin/unlock')
@auth()
def shopease_admin_unlock(current_user):
    if current_user['role'] == 'admin':
        session['shopease_admin_unlocked'] = True
        return jsonify({'message': 'SHOPEASE admin dashboard unlocked.', 'unlocked': True})
    payload = request.get_json(silent=True) or {}
    password = str(payload.get('password', '')).strip()
    if not password:
        return jsonify({'error': 'Admin password is required.'}), 400
    admin_user = shopease_admin_account()
    if not check_password_hash(admin_user['password_hash'], password):
        return jsonify({'error': 'Invalid SHOPEASE admin password.'}), 401
    session['shopease_admin_unlocked'] = True
    return jsonify({'message': 'SHOPEASE admin dashboard unlocked.', 'unlocked': True})


@app.post('/api/shopease/admin/lock')
@app.post('/api/shopeasy/admin/lock')
@auth()
def shopease_admin_lock(current_user):
    session['shopease_admin_unlocked'] = current_user['role'] == 'admin'
    return jsonify({'message': 'Returned to SHOPEASE user dashboard.', 'unlocked': bool(session.get('shopease_admin_unlocked'))})


@app.get('/api/admin/dashboard')
@auth('admin')
def admin_dashboard(current_user):
    return jsonify(admin_dashboard_payload())


@app.post('/api/permissions')
@auth('user')
def update_permission(current_user):
    payload = request.get_json(silent=True) or {}
    try:
        key = validate_permission(payload.get('permission_key'))
        status = validate_status(payload.get('status'))
    except ValueError as error:
        return jsonify({'error': str(error)}), 400
    shop = business()
    set_permission(current_user['id'], shop['id'], key, status, 'PrivacyGuard dashboard')
    add_log(current_user['id'], shop['id'], key, 'consent_change', status, 'PrivacyGuard dashboard', f"{current_user['name']} {status} {PERMISSIONS[key]['label'].lower()} access from the user dashboard.")
    return jsonify({'message': 'Permission updated.', 'dashboard': user_dashboard_payload(current_user['id'])})


@app.post('/api/user/notification-email')
@auth('user')
def update_notification_email(current_user):
    payload = request.get_json(silent=True) or {}
    try:
        notification_email = validate_email_address(payload.get('notification_email'))
    except ValueError as error:
        return jsonify({'error': str(error)}), 400
    update_document('users', {'id': current_user['id']}, {'$set': {'notification_email': notification_email}})
    return jsonify({'message': 'Notification email updated.', 'dashboard': user_dashboard_payload(current_user['id'])})


@app.post('/api/user/pending-emails/sync')
@auth('user')
def sync_pending_emails(current_user):
    synced = retry_pending_emails(current_user['id'], limit=10)
    return jsonify({'synced': synced, 'dashboard': user_dashboard_payload(current_user['id'])})


@app.post('/api/admin/permissions')
@auth('admin')
def admin_update_permission(current_user):
    payload = request.get_json(silent=True) or {}
    try:
        target_id = int(payload.get('user_id'))
        key = validate_permission(payload.get('permission_key'))
        status = validate_status(payload.get('status'))
    except (TypeError, ValueError):
        return jsonify({'error': 'A valid target user and permission update are required.'}), 400
    target_user = find_document('users', {'id': target_id, 'role': 'user'})
    if target_user is None:
        return jsonify({'error': 'Target customer not found.'}), 404
    shop = business()
    set_permission(target_user['id'], shop['id'], key, status, 'Admin console')
    add_log(target_user['id'], shop['id'], key, 'consent_change', status, 'Admin console', f"{current_user['name']} {status} {PERMISSIONS[key]['label'].lower()} access for {target_user['email']}.")
    return jsonify({'message': 'Customer permission updated.', 'dashboard': admin_dashboard_payload()})


@app.post('/api/shopease/admin/access')
@app.post('/api/shopeasy/admin/access')
@auth_shopease_admin
def shopease_admin_access(current_user):
    payload = request.get_json(silent=True) or {}
    try:
        target_id = int(payload.get('user_id'))
        key = validate_permission(payload.get('permission_key'))
    except (TypeError, ValueError):
        return jsonify({'error': 'A valid customer and permission are required.'}), 400
    if key not in REQUEST_FLOW:
        return jsonify({'error': 'SHOPEASE admin only manages location, camera, and microphone here.'}), 400
    target_user = find_document('users', {'id': target_id, 'role': 'user'})
    if target_user is None:
        return jsonify({'error': 'Target customer not found.'}), 404
    shop = business()
    permission = find_document('permissions', {'user_id': target_user['id'], 'business_id': shop['id'], 'permission_key': key})
    if permission is None:
        set_permission(target_user['id'], shop['id'], key, 'revoked', 'seed')
        permission = find_document('permissions', {'user_id': target_user['id'], 'business_id': shop['id'], 'permission_key': key})
    latest_snapshot = latest_real_access_snapshot(target_user['id'], shop['id'], key)
    outcome = 'tracked' if permission['status'] == 'granted' and latest_snapshot else 'blocked'
    action_verb = admin_action_verb(key)
    if outcome == 'tracked':
        details = (
            f"{current_user['name']} retrieved {PERMISSIONS[key]['label'].lower()} data for {target_user['email']} "
            f"from the SHOPEASE admin dashboard. {describe_real_access_snapshot(latest_snapshot)}"
        )
        metadata = {'data_snapshot_id': latest_snapshot['id']}
    elif permission['status'] != 'granted':
        details = f"{current_user['name']} attempted to use {PERMISSIONS[key]['label'].lower()} access for {target_user['email']}, but PrivacyGuard has it revoked."
        metadata = None
    else:
        details = f"{current_user['name']} attempted to retrieve {PERMISSIONS[key]['label'].lower()} data for {target_user['email']}, but the customer has not granted real browser access in SHOPEASE yet."
        metadata = None
    add_log(target_user['id'], shop['id'], key, 'admin_data_access', outcome, SHOP_ADMIN_SOURCE, details, metadata=metadata)
    alert = maybe_shop_admin_hourly_alert(target_user['id'], shop['id'], key) if outcome == 'tracked' else None
    message = (
        f"{action_verb.title()} for {target_user['name']}. {describe_real_access_snapshot(latest_snapshot)}"
        if outcome == 'tracked'
        else f"{PERMISSIONS[key]['label']} data is not available for {target_user['name']}. Ask the customer to grant real browser access in SHOPEASE first."
    )
    return jsonify(
        {
            'message': message,
            'alert': alert,
            'admin_dashboard': shopease_admin_payload(current_user['id']),
        }
    )


@app.post('/api/shopease/access-request')
@app.post('/api/shopeasy/access-request')
@auth('user')
def shopease_access_request(current_user):
    payload = request.get_json(silent=True) or {}
    try:
        product_id = int(payload.get('product_id'))
        key = validate_permission(payload.get('permission_key'))
        decision = validate_status(payload.get('decision'))
    except (TypeError, ValueError):
        return jsonify({'error': 'Product, permission, and decision are required.'}), 400
    shop = business()
    product = find_document('products', {'id': product_id, 'business_id': shop['id']})
    if product is None:
        return jsonify({'error': 'Product not found.'}), 404
    snapshot = None
    if decision == 'granted' and key in REQUEST_FLOW:
        snapshot = add_real_access_snapshot(current_user['id'], shop['id'], key, product, payload.get('real_access'))
        if snapshot is None:
            return jsonify({'error': f"Real browser {PERMISSIONS[key]['label'].lower()} access is required before this permission can be granted in SHOPEASE."}), 400
    set_permission(current_user['id'], shop['id'], key, decision, 'SHOPEASE cart flow')
    details = f"{product['name']} requested {PERMISSIONS[key]['label'].lower()} permission during the add-to-cart flow. Decision: {decision}."
    add_log(current_user['id'], shop['id'], key, 'consent_change', decision, 'SHOPEASE add-to-cart', details)
    if snapshot:
        add_log(
            current_user['id'],
            shop['id'],
            key,
            'browser_data_capture',
            'tracked',
            'SHOPEASE customer browser',
            f"{product['name']} captured real {PERMISSIONS[key]['label'].lower()} access with browser permission. {describe_real_access_snapshot(snapshot)}",
            metadata={'data_snapshot_id': snapshot['id']},
        )
    return jsonify(
        {
            'message': f"{PERMISSIONS[key]['label']} access {decision}.",
            'activity_notice': None,
            'alert': None,
            'dashboard': user_dashboard_payload(current_user['id']),
            'storefront': storefront_payload(current_user['id']),
        }
    )


@app.post('/api/shopease/cart/remove')
@app.post('/api/shopeasy/cart/remove')
@auth('user')
def shopease_remove_cart_item(current_user):
    payload = request.get_json(silent=True) or {}
    try:
        item_id = int(payload.get('item_id'))
    except (TypeError, ValueError):
        return jsonify({'error': 'A valid cart item is required.'}), 400
    item = find_document('cart_items', {'id': item_id, 'user_id': current_user['id']})
    if item is None:
        return jsonify({'error': 'Cart item not found.'}), 404
    delete_documents('cart_items', {'id': item_id})
    return jsonify(
        {
            'message': f"{item['product_name']} removed from cart.",
            'dashboard': user_dashboard_payload(current_user['id']),
            'storefront': storefront_payload(current_user['id']),
        }
    )


@app.post('/api/shopease/permissions')
@app.post('/api/shopeasy/permissions')
@auth('user')
def shopease_update_permission(current_user):
    payload = request.get_json(silent=True) or {}
    try:
        key = validate_permission(payload.get('permission_key'))
        status = validate_status(payload.get('status'))
    except ValueError as error:
        return jsonify({'error': str(error)}), 400
    if key not in REQUEST_FLOW:
        return jsonify({'error': 'SHOPEASE only manages location, camera, and microphone here.'}), 400
    shop = business()
    set_permission(current_user['id'], shop['id'], key, status, 'SHOPEASE permission center')
    add_log(
        current_user['id'],
        shop['id'],
        key,
        'consent_change',
        status,
        'SHOPEASE permission center',
        f"{current_user['name']} {status} {PERMISSIONS[key]['label'].lower()} access from the SHOPEASE permission card.",
    )
    return jsonify(
        {
            'message': f"{PERMISSIONS[key]['label']} access {status} in SHOPEASE.",
            'dashboard': user_dashboard_payload(current_user['id']),
            'storefront': storefront_payload(current_user['id']),
        }
    )


@app.post('/api/shopease/cart')
@app.post('/api/shopeasy/cart')
@auth('user')
def shopease_cart(current_user):
    payload = request.get_json(silent=True) or {}
    try:
        product_id = int(payload.get('product_id'))
    except (TypeError, ValueError):
        return jsonify({'error': 'A valid product is required.'}), 400
    shop = business()
    product = find_document('products', {'id': product_id, 'business_id': shop['id']})
    if product is None:
        return jsonify({'error': 'Product not found.'}), 404
    insert_document(
        'cart_items',
        {
            'user_id': current_user['id'],
            'business_id': shop['id'],
            'product_id': product['id'],
            'product_name': product['name'],
            'price': product['price'],
            'created_at': now_iso(),
        },
    )
    add_log(current_user['id'], shop['id'], 'shopping_preferences', 'cart_action', 'granted', 'SHOPEASE add-to-cart', f"{product['name']} was added to the cart after privacy review.")
    return jsonify(
        {
            'message': f"{product['name']} added to cart.",
            'dashboard': user_dashboard_payload(current_user['id']),
            'storefront': storefront_payload(current_user['id']),
        }
    )


@app.get('/api/health')
def health():
    return jsonify({'status': 'ok', 'database': MONGO_DB_NAME, 'uri': MONGO_URI, 'business': SHOP_NAME, 'route': SHOP_ROUTE})


init_db()
seed()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', '5000'))
    debug = os.environ.get('FLASK_DEBUG', '0').strip().lower() in ('1', 'true', 'yes')
    app.run(host='0.0.0.0', port=port, debug=debug)
