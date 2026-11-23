# Offline API contract inventory

Run the inventory utility on a local source file or pipe one contract into it:

```sh
go run ./cmd/contract-inventory ./api.yaml
go run ./cmd/contract-inventory -format js -summary ./routes.js
go run ./cmd/contract-inventory -graphql-location /gateway < introspection.json
```

The JSON output lists declared method, base, path, parameter types and locations,
request media types, authentication schemes, and format. GraphQL and SOAP
retain individual operations and their parameters on their shared endpoint.
`-summary` reports the count and up to five entries. Duplicate declarations at
the same base, method, and path are combined; distinct bases stay separate.

The input limit is 2 MiB. OpenAPI 3.x and Swagger 2.0 accept JSON or YAML and
resolve document-local references only. Postman v2.x infers types from examples
where possible, without including example values. WSDL support covers 1.1 SOAP
and HTTP bindings with local message and schema declarations. JavaScript
support is limited to literal Axios, fetch, Express-style `app` or `router`
calls, and Vue-style route objects; it does not interpret dynamic routes.
The tool does not execute scripts, fetch URLs or imports, send test requests,
or write to task assets.
