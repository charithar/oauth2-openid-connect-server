<?php

declare(strict_types=1);

namespace Charithar\OpenIDConnectServer\Logout;

use Psr\Http\Message\ServerRequestInterface;

/**
 * Session teardown is app/framework-specific, so LogoutRequestHandler
 * delegates to this rather than assuming any particular session mechanism.
 */
interface LogoutSessionHandlerInterface
{
    /**
     * Called only after id_token_hint validated. $request carries the
     * LogoutRequestHandler::ATTRIBUTE_* attributes: the validated hint, the
     * resolved client identifier and (when present) the hint's `sub`.
     *
     * These attributes identify who the hint was issued to, NOT who is making
     * this request. An id_token_hint is not a credential: anyone holding a
     * copy of it (browser history, logs, a leaked URL) can call the logout
     * endpoint with it, for as long as its signature verifies. Treat the
     * `sub`/client pair as a statement about which session to end, and think
     * twice before doing anything destructive keyed on it alone (e.g.
     * revoking all of that user's refresh tokens).
     */
    public function terminate(ServerRequestInterface $request): void;
}
