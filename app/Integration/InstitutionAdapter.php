<?php
declare(strict_types=1);

namespace DocVerify\Integration;

/**
 * Contract every institution-integration adapter must satisfy (FR66).
 *
 * An adapter is responsible for turning a document reference into the
 * authoritative record held by the issuing organization. The web check uses
 * ApiAdapter (a
 * read-only REST integration with the organization's own system).
 */
interface InstitutionAdapter
{
    /**
     * Look up the authoritative record for a reference inside a domain.
     *
     * @return array{
     *   reference:string,
     *   holder_name:string,
     *   institution:string,
     *   status:string,
     *   fields:array<string,string>
     * }|null  null when no record is found (FR24 -> UNABLE TO VERIFY)
     */
    public function findRecord(string $domain, string $reference): ?array;

    /** Human-readable description of how the record was obtained (for the report). */
    public function describe(): string;
}
