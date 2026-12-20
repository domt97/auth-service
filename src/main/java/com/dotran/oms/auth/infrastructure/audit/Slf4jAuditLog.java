package com.dotran.oms.auth.infrastructure.audit;

import com.dotran.oms.auth.application.port.out.AuditLog;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.core.domain.id.UserId;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * The audit log (BR-USR-12) on logger {@value #LOGGER}, which has its own appender (logback-spring.xml) until open
 * question 78 decides where it is stored. The only logger that carries a client address; never the handle. The
 * request id comes from the MDC.
 */
@Component
public class Slf4jAuditLog implements AuditLog {

    static final String LOGGER = "oms.auth.audit";
    private static final Logger AUDIT = LoggerFactory.getLogger(LOGGER);

    @Override
    public void signInFailed(SignInReason reason, ClientIp clientIp, UserId userId) {
        if (userId == null) {
            AUDIT.info("event=SIGN_IN_FAILED reason={} clientIp={}", reason, clientIp.address());
        } else {
            AUDIT.info("event=SIGN_IN_FAILED reason={} clientIp={} userId={}", reason, clientIp.address(),
                    userId.getValue());
        }
    }

    @Override
    public void signUpRefused(SignUpReason reason, ClientIp clientIp) {
        AUDIT.info("event=SIGN_UP_REFUSED reason={} clientIp={}", reason, clientIp.address());
    }

    @Override
    public void passwordChangeRefused(PasswordChangeReason reason, ClientIp clientIp, UserId userId) {
        AUDIT.info("event=PASSWORD_CHANGE_REFUSED reason={} clientIp={} userId={}", reason, clientIp.address(),
                userId.getValue());
    }
}
