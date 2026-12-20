package com.dotran.oms.auth.domain.model;

import com.dotran.oms.auth.domain.exception.InvalidInputException;
import com.dotran.oms.auth.domain.exception.PasswordPolicyException;
import com.dotran.oms.core.domain.id.UserId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("Account types")
class AccountTypesTest {

    @Nested
    @DisplayName("NewPassword (BR-USR-09: not the handle, ignoring ASCII case)")
    class NewPasswordTest {

        private final Handle handle = Handle.parse("owner.name12");

        @Test
        @DisplayName("12 and 128 characters pass; never trimmed; toString shows nothing")
        void bounds() {
            assertThat(NewPassword.of("x".repeat(12), handle).value()).hasSize(12);
            assertThat(NewPassword.of("y".repeat(128), handle).value()).hasSize(128);
            assertThat(NewPassword.of("  padded pass  ", handle).value()).isEqualTo("  padded pass  ");
            assertThat(NewPassword.of("a-secret-password", handle).toString()).isEmpty();
        }

        @Test
        @DisplayName("null or empty → 400 (field password); 11 or 129 characters → the password rule")
        void lengths() {
            assertThatThrownBy(() -> NewPassword.of(null, handle)).isInstanceOfSatisfying(InvalidInputException.class,
                    e -> assertThat(e.field()).isEqualTo("password"));
            assertThatThrownBy(() -> NewPassword.of("", handle)).isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> NewPassword.of("x".repeat(11), handle))
                    .isInstanceOf(PasswordPolicyException.class);
            assertThatThrownBy(() -> NewPassword.of("x".repeat(129), handle))
                    .isInstanceOf(PasswordPolicyException.class);
        }

        @ParameterizedTest(name = "\"{0}\" is the handle → refused")
        @ValueSource(strings = {"owner.name12", "OWNER.NAME12", "Owner.Name12"})
        void handleAnyCase(String password) {
            assertThatThrownBy(() -> NewPassword.of(password, handle)).isInstanceOf(PasswordPolicyException.class);
        }

        @Test
        @DisplayName("only ASCII A-Z are folded: the Kelvin sign or a dotted İ is not the handle")
        void asciiOnly() {
            Handle k = Handle.parse("kilo.watt.12");
            assertThat(NewPassword.of("\u212Ailo.watt.12", k).value()).startsWith("\u212A");
            Handle i = Handle.parse("india.india1");
            assertThat(NewPassword.of("\u0130ndia.india1", i).value()).startsWith("\u0130");
        }

        @Test
        @DisplayName("the handle inside a longer password is allowed (the rule is 'equal to')")
        void containsHandle() {
            assertThat(NewPassword.of("owner.name12!", handle).value()).isEqualTo("owner.name12!");
        }
    }

    @Nested
    @DisplayName("StaffUserId (a path id)")
    class StaffUserIdTest {

        @Test
        @DisplayName("a lower-case UUID → the UserId")
        void ok() {
            assertThat(StaffUserId.parse("0b5f3c3e-9d4a-4c1b-8f0e-2a7d6e1c9b10"))
                    .isEqualTo(UserId.of("0b5f3c3e-9d4a-4c1b-8f0e-2a7d6e1c9b10"));
        }

        @ParameterizedTest(name = "\"{0}\" → 400")
        @ValueSource(strings = {"", "user-1", "0B5F3C3E-9D4A-4C1B-8F0E-2A7D6E1C9B10",
                "0b5f3c3e-9d4a-4c1b-8f0e-2a7d6e1c9b10/../x", "0b5f3c3e9d4a4c1b8f0e2a7d6e1c9b10"})
        void refused(String value) {
            assertThatThrownBy(() -> StaffUserId.parse(value)).isInstanceOfSatisfying(InvalidInputException.class,
                    e -> assertThat(e.field()).isEqualTo("userId"));
            assertThat(StaffUserId.isValid(value)).isFalse();
        }

        @Test
        @DisplayName("null → 400")
        void nullValue() {
            assertThatThrownBy(() -> StaffUserId.parse(null)).isInstanceOf(InvalidInputException.class);
        }
    }
}
