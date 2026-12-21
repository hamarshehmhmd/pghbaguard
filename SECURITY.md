# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub Security Advisories for [hamarshehmhmd/pghbaguard](https://github.com/hamarshehmhmd/pghbaguard/security/advisories/new).

Do not open a public issue for a vulnerability, and do not include live credentials in an example. A `pg_hba.conf` snippet with redacted secrets is enough.

pghbaguard reads the files you pass it and the includes and `@file` lists those files name. It does not phone home. Treat its JSON, SARIF, and human output as a copy of those files: auth options such as `ldapbindpasswd` are echoed in snippets so you can find the line.
