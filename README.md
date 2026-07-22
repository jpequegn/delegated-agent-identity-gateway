# Delegated Agent Identity Gateway

A synthetic Go learning lab for policy-before-mint delegated credentials at an
MCP tool boundary.

The project demonstrates how a gateway can preserve user and agent identity,
evaluate authority before credential creation, mint narrowly scoped local
credentials, and retain sanitized evidence about the decision chain.

> [!CAUTION]
> This repository is not a production identity provider. Use only synthetic
> identities, locally generated test keys, mock tools, and isolated resources.
> Never connect it to cloud accounts, production OAuth providers, real secrets,
> or workplace traces.

## Architecture

```text
synthetic user + agent + proposed tool call
                    |
                    v
          delegated identity gateway
        validate -> policy -> local issuer
                    |
                    v
             mock MCP resource
                    |
                    v
            sanitized receipts
```

## Development

Requires Go 1.25 or newer.

```bash
make check
make run
```

The implementation is developed through the task backlog linked to
[project-ideas #182](https://github.com/jpequegn/project-ideas/issues/182).
