<?php
namespace Kanboard\Plugin\Vault\Model;

use InvalidArgumentException;
use Kanboard\Plugin\Vault\Crypto\CryptoException;
use Throwable;

// How a failure reaches the browser (T6 minor, R28, R33). Only a VaultException's fixed code is ever shown; every
// other exception (a CryptoException on a write, an unknown object type, a database error) is the one generic
// 'failed', with no message, class or stack. The status codes follow the spec's throttling rules: a principal's
// second concurrent Argon2 run gets 429, all slots busy gets 503 with Retry-After: 2.
final class VaultFailure
{
    public const RETRY_AFTER = 2;

    // A VaultException code → [HTTP status, the reason the client sees].
    public const MAP = [
        'unlock_failed' => [401, 'unlock_failed'],
        'rate_limited' => [429, 'rate_limited'],
        'busy' => [429, 'rate_limited'],
        'busy_global' => [503, 'busy'],
        'https_required' => [403, 'https_required'],
        // R72: a Steward switch-user session is active (SwitchedSessionGuard).
        'switched' => [403, 'switched'],
        'locked' => [401, 'locked'],
        'passphrase_weak' => [422, 'passphrase_weak'],
        'passphrase_reuse' => [422, 'passphrase_reuse'],
        'passphrase_mismatch' => [422, 'passphrase_mismatch'],
        'already_enrolled' => [409, 'already_enrolled'],
        // Important 4: this user id still belongs to a deleted user's orphans (SQLite reuses ids).
        'id_held_by_orphans' => [409, 'id_held_by_orphans'],
        'not_enrolled' => [409, 'not_enrolled'],
        'not_found' => [404, 'not_found'],
        // An orphan claim by an admin who holds no grant on the entry (Minor 2).
        'not_allowed' => [403, 'not_allowed'],
        'conflict' => [409, 'conflict'],
        'payload_invalid' => [400, 'payload_invalid'],
        'payload_too_large' => [413, 'payload_too_large'],
        // KeePassXC import: over 20,000 entries in one import, or over 100 in one batch (Task 22).
        'import_limit' => [413, 'import_limit'],
        'invalid_move' => [400, 'invalid_move'],
        'integrity_error' => [409, 'integrity_error'],
        'rotation_in_progress' => [409, 'rotation_in_progress'],
        'rotation_needs_factors' => [409, 'rotation_needs_factors'],
        'rotation_incomplete' => [409, 'rotation_incomplete'],
        'policy_forbids' => [403, 'policy_forbids'],
        'agent_read_only' => [422, 'agent_read_only'],
        'owner_not_enrolled' => [409, 'owner_not_enrolled'],
        'agent_owns_objects' => [409, 'agent_owns_objects'],
        'agents_unavailable' => [409, 'agents_unavailable'],
        // Hardware keys (T20). rp_id_mismatch is said plainly (spec: "unlock reports a mismatch plainly").
        'application_url_required' => [409, 'application_url_required'],
        'rp_id_mismatch' => [409, 'rp_id_mismatch'],
        'hw_key_invalid' => [400, 'hw_key_invalid'],
        'hw_keys_required' => [409, 'hw_keys_required'],
        'hw_key_limit' => [409, 'hw_key_limit'],
        'hw_enrolment_required' => [403, 'hw_enrolment_required'],
        'hw_assertion_required' => [403, 'hw_assertion_required'],
        // Server sharing (spec amendment): a Server grant while Server is off.
        'server_off' => [409, 'server_off'],
        // Paired devices (DeviceVault). bad_device is one answer for an unknown, expired or revoked device and for a wrong
        // token; not_found is one answer for an object that is missing and one the device was not given.
        'devices_off' => [403, 'devices_off'],
        'bad_code' => [404, 'bad_code'],
        'bad_device' => [401, 'bad_device'],
        'device_pending' => [403, 'device_pending'],
        'device_groups_needed' => [422, 'device_groups_needed'],
        'device_limit' => [409, 'device_limit'],
        'device_changed' => [409, 'device_changed'],
        'read_only' => [403, 'read_only'],
        'human_only' => [403, 'human_only'],
        'uuid_conflict' => [409, 'uuid_conflict'],
        'too_many' => [400, 'too_many'],
    ];

    /** @return array{0:int,1:string} [status, reason] */
    public static function map(Throwable $e): array
    {
        if ($e instanceof VaultException && isset(self::MAP[$e->errorCode()])) {
            return self::MAP[$e->errorCode()];
        }
        // The Server key file is missing or unsafe (turning Server on); the deployment checks say which, never where.
        if ($e instanceof ServerKeyUnavailable) {
            return [409, ServerKeyUnavailable::REASON];
        }
        if ($e instanceof VaultException || $e instanceof InvalidArgumentException || $e instanceof CryptoException) {
            return [400, 'failed'];
        }
        return [500, 'failed'];
    }

    // R33: a passphrase ceremony that started has taken effect whether or not its rotation finished, so PENDING is
    // a success ("finishes at next unlock"). A passphrase change drops the personal recovery code (R36): when the
    // policy allows codes, offer_recovery_code asks the UI to offer a new one (the hook T13 builds on).
    /** @return array<string,mixed> */
    // $ceremony: 'passphrase' (a passphrase change) or 'keys' (Rotate my keys), for the PENDING message.
    public static function rotationResult(string $result, string $policy, string $ceremony = 'passphrase'): array
    {
        $pending = $result === RotationService::PENDING;
        $out = ['ok' => true, 'rotation' => $pending ? 'pending' : 'done'];
        if ($pending) {
            $out['message'] = $ceremony === 'keys'
                ? t('Your keys are rotated. Re-encrypting your vault finishes at your next unlock.')
                : t('Your passphrase is changed. Re-encrypting your vault finishes at your next unlock.');
        }
        $out['offer_recovery_code'] = $policy !== VaultSettings::POLICY_NONE;
        return $out;
    }
}
