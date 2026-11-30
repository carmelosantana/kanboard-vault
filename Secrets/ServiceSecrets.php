<?php
namespace Kanboard\Plugin\Vault\Secrets;

// The consumer API (spec amendment): used by unattended plugins acting through Server.
// The container has it as 'vaultSecrets' only while Server sharing is on.
interface ServiceSecrets
{
    /** Server is on and its key provider opens its key now. */
    public function available(): bool;

    /** One field of one entry, for $consumer. Every refusal is a ServiceSecretException carrying only its reason. */
    public function read(string $consumer, #[\SensitiveParameter] string $ref, ?string $jobRef = null): SecretValue;

    /**
     * Creates an entry in a designated target group and grants the calling consumer read access to its supplied fields.
     * @param array<string, string> $fields
     */
    public function create(string $consumer, int $groupId, #[\SensitiveParameter] string $title, #[\SensitiveParameter] array $fields, ?string $jobRef = null): int;

    /**
     * Replaces granted fields on a Server-created entry, including the ref's field, and returns the new version.
     * @param array<string, string> $fields
     */
    public function write(string $consumer, #[\SensitiveParameter] string $ref, int $expectedVersion, #[\SensitiveParameter] array $fields, ?string $jobRef = null): int;

    /** Whether $ref would be readable, for settings pages: no title, no value, no audit row, no token spent. */
    public function describe(#[\SensitiveParameter] string $ref): RefStatus;
}
