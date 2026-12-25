package com.dotran.oms.auth.infrastructure.rest;

import com.dotran.oms.auth.application.exception.PasswordChangeUnknownException;
import com.dotran.oms.auth.application.exception.CurrentPasswordInvalidException;
import com.dotran.oms.auth.domain.exception.PasswordPolicyException;
import com.dotran.oms.auth.application.exception.HandleTakenException;
import com.dotran.oms.auth.application.exception.AdminWriteRefusedException;
import com.dotran.oms.auth.application.exception.IdentityProviderUnavailableException;
import com.dotran.oms.auth.application.exception.RateLimitedException;
import com.dotran.oms.auth.application.exception.SessionEndedException;
import com.dotran.oms.auth.application.exception.SignInRefusedException;
import com.dotran.oms.auth.domain.exception.InvalidInputException;
import com.dotran.oms.core.rest.ErrorResponse;
import com.dotran.oms.core.rest.GlobalExceptionHandler;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.lang.NonNull;
import org.springframework.lang.Nullable;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.ServletWebRequest;
import org.springframework.web.context.request.WebRequest;

import java.time.Duration;
import java.time.Instant;

/**
 * oms-core's handler with this service's errors, and logging that never carries an exception message: a message here
 * can quote a request body (a JSON parse error quotes the token or password it failed on). The oms-core handler itself
 * is left out of the component scan (AuthServiceApplication); this subclass replaces it.
 * Framework errors (405, 404, 406 ...) are an {@link ErrorResponse} with the status name as code.
 * <ul>
 *   <li>400 VALIDATION: a missing, blank or too long value, or an unreadable body (fixed message, nothing echoed);</li>
 *   <li>401 SESSION_ENDED: Keycloak answered {@code invalid_grant} to a refresh, or change password for a user who is
 *       not staff or is a platform admin;</li>
 *   <li>401 INVALID_CREDENTIALS: every refused sign-in, one body whatever the reason;</li>
 *   <li>409 HANDLE_TAKEN: sign-up with a handle that exists;</li>
 *   <li>422 PASSWORD_POLICY: a new password the password rule refuses (BR-USR-09);</li>
 *   <li>422 CURRENT_PASSWORD_INVALID: change password with a wrong current password;</li>
 *   <li>429 RATE_LIMITED + Retry-After: too many sign-ins or password changes for one (handle, address);</li>
 *   <li>503 PASSWORD_CHANGE_UNKNOWN + Retry-After: a password reset that may have applied (the gateway then deletes the session);</li>
 *   <li>503 AUTH_UNAVAILABLE + Retry-After: Keycloak unavailable, misconfigured, refused the admin token, or the
 *       breaker open.</li>
 * </ul>
 */
@Slf4j
@RestControllerAdvice
public class AuthExceptionHandler extends GlobalExceptionHandler {

    static final String VALIDATION = "VALIDATION";
    static final String SESSION_ENDED = "SESSION_ENDED";
    static final String AUTH_UNAVAILABLE = "AUTH_UNAVAILABLE";
    static final String INVALID_CREDENTIALS = "INVALID_CREDENTIALS";
    static final String RATE_LIMITED = "RATE_LIMITED";
    static final String HANDLE_TAKEN = "HANDLE_TAKEN";
    static final String PASSWORD_POLICY = "PASSWORD_POLICY";
    static final String CURRENT_PASSWORD_INVALID = "CURRENT_PASSWORD_INVALID";
    static final String PASSWORD_CHANGE_UNKNOWN = "PASSWORD_CHANGE_UNKNOWN";
    /** One wording for every endpoint (sign-in, refresh, account actions). */
    static final String UNAVAILABLE_MESSAGE = "The service is unavailable, try again later";

    @ExceptionHandler(InvalidInputException.class)
    public ResponseEntity<ErrorResponse> invalidInput(InvalidInputException ex, HttpServletRequest request) {
        log.warn("Rejected: {} field={}", ex.getClass().getSimpleName(), ex.field());
        return body(HttpStatus.BAD_REQUEST, VALIDATION, ex.getMessage(), request.getRequestURI(), null);
    }

    @ExceptionHandler(SessionEndedException.class)
    public ResponseEntity<ErrorResponse> sessionEnded(SessionEndedException ex, HttpServletRequest request) {
        return body(HttpStatus.UNAUTHORIZED, SESSION_ENDED, "Session ended", request.getRequestURI(), null);
    }

    @ExceptionHandler(SignInRefusedException.class)
    public ResponseEntity<ErrorResponse> signInRefused(SignInRefusedException ex, HttpServletRequest request) {
        return body(HttpStatus.UNAUTHORIZED, INVALID_CREDENTIALS, "Invalid username or password",
                request.getRequestURI(), null);
    }

    @ExceptionHandler(RateLimitedException.class)
    public ResponseEntity<ErrorResponse> rateLimited(RateLimitedException ex, HttpServletRequest request) {
        return body(HttpStatus.TOO_MANY_REQUESTS, RATE_LIMITED, "Too many attempts, try again later",
                request.getRequestURI(), ex.retryAfter());
    }

    @ExceptionHandler(IdentityProviderUnavailableException.class)
    public ResponseEntity<ErrorResponse> unavailable(IdentityProviderUnavailableException ex,
                                                     HttpServletRequest request) {
        return body(HttpStatus.SERVICE_UNAVAILABLE, AUTH_UNAVAILABLE, UNAVAILABLE_MESSAGE, request.getRequestURI(),
                ex.retryAfter());
    }

    @ExceptionHandler(AdminWriteRefusedException.class)
    public ResponseEntity<ErrorResponse> adminWriteRefused(AdminWriteRefusedException ex, HttpServletRequest request) {
        return body(HttpStatus.SERVICE_UNAVAILABLE, AUTH_UNAVAILABLE, UNAVAILABLE_MESSAGE, request.getRequestURI(),
                ex.retryAfter());
    }

    @ExceptionHandler(HandleTakenException.class)
    public ResponseEntity<ErrorResponse> handleTaken(HandleTakenException ex, HttpServletRequest request) {
        return body(HttpStatus.CONFLICT, HANDLE_TAKEN, "This username is taken", request.getRequestURI(), null);
    }

    @ExceptionHandler(CurrentPasswordInvalidException.class)
    public ResponseEntity<ErrorResponse> currentPasswordInvalid(CurrentPasswordInvalidException ex,
                                                                HttpServletRequest request) {
        return body(HttpStatus.UNPROCESSABLE_ENTITY, CURRENT_PASSWORD_INVALID, "The current password is not correct",
                request.getRequestURI(), null);
    }

    /** The reset may have applied: the gateway deletes the session. */
    @ExceptionHandler(PasswordChangeUnknownException.class)
    public ResponseEntity<ErrorResponse> passwordChangeUnknown(PasswordChangeUnknownException ex,
                                                               HttpServletRequest request) {
        return body(HttpStatus.SERVICE_UNAVAILABLE, PASSWORD_CHANGE_UNKNOWN,
                "The password change could not be confirmed, sign in again", request.getRequestURI(),
                ex.retryAfter());
    }

    @ExceptionHandler(PasswordPolicyException.class)
    public ResponseEntity<ErrorResponse> passwordPolicy(PasswordPolicyException ex, HttpServletRequest request) {
        return body(HttpStatus.UNPROCESSABLE_ENTITY, PASSWORD_POLICY, "The password does not meet the password rule",
                request.getRequestURI(), null);
    }

    @Override
    protected ResponseEntity<Object> handleHttpMessageNotReadable(@NonNull HttpMessageNotReadableException ex,
                                                                  @NonNull HttpHeaders headers,
                                                                  @NonNull HttpStatusCode status,
                                                                  @NonNull WebRequest request) {
        log.warn("Rejected: {}", ex.getClass().getSimpleName());
        String path = ((ServletWebRequest) request).getRequest().getRequestURI();
        return new ResponseEntity<>(error(HttpStatus.BAD_REQUEST, VALIDATION, "Malformed request body", path),
                HttpStatus.BAD_REQUEST);
    }

    /**
     * Every other framework error (405, 404 for an unknown path, 406, 415 from MVC ...) as an {@link ErrorResponse}
     * whose code is the status name, instead of Spring's ProblemDetail; its headers (e.g. Allow) are kept.
     */
    @Override
    protected ResponseEntity<Object> handleExceptionInternal(@NonNull Exception ex, @Nullable Object body,
                                                             @NonNull HttpHeaders headers,
                                                             @NonNull HttpStatusCode statusCode,
                                                             @NonNull WebRequest request) {
        HttpStatus status = HttpStatus.resolve(statusCode.value());
        HttpStatus known = status == null ? HttpStatus.INTERNAL_SERVER_ERROR : status;
        if (known.is5xxServerError()) {
            logError(ex);
        }
        String path = request instanceof ServletWebRequest servlet ? servlet.getRequest().getRequestURI() : null;
        return new ResponseEntity<>(error(known, known.name(), known.getReasonPhrase(), path), headers, known);
    }

    /** 401 and 403 from oms-core exceptions: the class only. */
    @Override
    protected void logDenied(Exception ex) {
        log.warn("Denied: {}", ex.getClass().getSimpleName());
    }

    /** An unexpected 500: the class and a stack trace whose messages are all removed. */
    @Override
    protected void logError(Exception ex) {
        log.error("Unexpected {}", ex.getClass().getName(), Redacted.of(ex));
    }

    private static ResponseEntity<ErrorResponse> body(HttpStatus status, String code, String message, String path,
                                                      Duration retryAfter) {
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(status);
        if (retryAfter != null) {
            builder.header(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1, (retryAfter.toMillis() + 999) / 1000)));
        }
        return builder.body(error(status, code, message, path));
    }

    private static ErrorResponse error(HttpStatus status, String code, String message, String path) {
        return ErrorResponse.builder().timestamp(Instant.now()).status(status.value()).error(message).code(code)
                .path(path).build();
    }

    /** A copy of a throwable chain with class names and stack frames only (no message, no suppressed). */
    static final class Redacted extends RuntimeException {

        /** The cause goes in here: {@code initCause} is refused once this constructor was given one, even null. */
        private Redacted(String className, Throwable cause) {
            super(className, cause, false, true);
        }

        static Redacted of(Throwable t) {
            return copy(t, 0);
        }

        private static Redacted copy(Throwable t, int depth) {
            Throwable cause = t.getCause() == null || depth == 8 ? null : copy(t.getCause(), depth + 1);
            Redacted r = new Redacted(t.getClass().getName(), cause);
            r.setStackTrace(t.getStackTrace());
            return r;
        }

        @Override
        public String toString() {
            return getMessage();
        }
    }
}
