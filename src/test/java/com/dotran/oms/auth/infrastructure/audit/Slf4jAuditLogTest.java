package com.dotran.oms.auth.infrastructure.audit;

import com.dotran.oms.auth.application.port.out.AuditLog.SignInReason;
import com.dotran.oms.auth.domain.model.ClientIp;
import com.dotran.oms.core.domain.id.UserId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(OutputCaptureExtension.class)
@DisplayName("Slf4jAuditLog")
class Slf4jAuditLogTest {

    @Test
    @DisplayName("event, reason, address; the user only when given")
    void lines(CapturedOutput output) {
        Slf4jAuditLog audit = new Slf4jAuditLog();
        audit.signInFailed(SignInReason.INVALID_CREDENTIALS, ClientIp.parse("203.0.113.7"), null);
        audit.signInFailed(SignInReason.NOT_STAFF, ClientIp.parse("2001:db8::5"), UserId.of("u-1"));
        assertThat(output.getOut())
                .contains("event=SIGN_IN_FAILED reason=INVALID_CREDENTIALS clientIp=203.0.113.7")
                .contains("event=SIGN_IN_FAILED reason=NOT_STAFF clientIp=2001:db8:0:0:0:0:0:5 userId=u-1");
    }
}
