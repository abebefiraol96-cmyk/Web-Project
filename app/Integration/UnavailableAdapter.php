<?php
declare(strict_types=1);

namespace DocVerify\Integration;

final class UnavailableAdapter implements InstitutionAdapter
{
    public function describe(): string
    {
        return 'No issuer source is configured.';
    }

    public function findRecord(string $domain, string $reference): ?array
    {
        return null;
    }
}
