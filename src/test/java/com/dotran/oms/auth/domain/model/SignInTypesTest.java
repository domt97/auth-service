package com.dotran.oms.auth.domain.model;

import com.dotran.oms.auth.domain.exception.InvalidInputException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.UnknownHostException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("Handle, Password, ClientIp")
class SignInTypesTest {

    @Nested
    @DisplayName("Handle")
    class HandleTest {

        @Test
        @DisplayName("lower-cased; dots, underscores, hyphens allowed; 3 and 64 characters")
        void valid() {
            assertThat(Handle.parse("Owner.One_2-x").value()).isEqualTo("owner.one_2-x");
            assertThat(Handle.parse("abc").value()).isEqualTo("abc");
            assertThat(Handle.parse("a".repeat(64)).value()).hasSize(64);
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "ab", " owner", "owner ", "own er", "owner@oms.test", "ownér",
                "service-account-oms-auth", "SERVICE-ACCOUNT-x1", "\u212Aelvin", "o\u0131wner"})
        @DisplayName("rejected: too short, spaces, email, non-ASCII, service accounts, the Kelvin sign")
        void invalid(String raw) {
            assertThatThrownBy(() -> Handle.parse(raw)).isInstanceOf(InvalidInputException.class)
                    .hasMessage("username is invalid");
        }

        @ParameterizedTest
        @ValueSource(strings = {"abc", "A12", "1.a", "___z"})
        @DisplayName("a new handle: one letter is enough, in either case")
        void newHandle(String raw) {
            assertThat(Handle.parseNew(raw)).isEqualTo(Handle.parse(raw));
        }

        @ParameterizedTest
        @ValueSource(strings = {"123", "0905550005", "1.2", "___",
                "1234567890123456789012345678901234567890123456789012345678901234"})
        @DisplayName("without a letter: refused as a new handle, still valid for an existing account (BR-USR-08)")
        void noLetter(String raw) {
            assertThatThrownBy(() -> Handle.parseNew(raw)).isInstanceOf(InvalidInputException.class)
                    .hasMessage("username is invalid");
            assertThat(Handle.parse(raw).value()).isEqualTo(raw);
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "ab", "own er", "owner@oms.test", "service-account-x1", "\u212Aelvin", "\u212A12"})
        @DisplayName("a new handle: refused for everything parse refuses")
        void newHandleInvalid(String raw) {
            assertThatThrownBy(() -> Handle.parseNew(raw)).isInstanceOf(InvalidInputException.class);
        }

        @Test
        @DisplayName("null and 65 characters rejected; toString shows nothing")
        void edges() {
            assertThatThrownBy(() -> Handle.parse(null)).isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> Handle.parseNew(null)).isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> Handle.parse("a".repeat(65))).isInstanceOf(InvalidInputException.class);
            assertThat(Handle.parse("owner").toString()).doesNotContain("owner");
        }
    }

    @Nested
    @DisplayName("Password")
    class PasswordTest {

        @Test
        @DisplayName("1 to 128 characters, kept as typed (spaces too); toString shows nothing")
        void valid() {
            assertThat(Password.of(" x ").value()).isEqualTo(" x ");
            assertThat(Password.of("p".repeat(128)).value()).hasSize(128);
            assertThat(Password.of("hunter2-secret").toString()).doesNotContain("hunter2");
        }

        @Test
        @DisplayName("null, empty and 129 characters rejected, naming the field only")
        void invalid() {
            for (String raw : new String[]{null, "", "p".repeat(129)}) {
                assertThatThrownBy(() -> Password.of(raw)).isInstanceOf(InvalidInputException.class)
                        .hasMessage("password is invalid");
            }
        }
    }

    @Nested
    @DisplayName("ClientIp")
    class ClientIpTest {

        private final ClientIp.LiteralParser noResolver = literal -> {
            throw new AssertionError("resolver called for " + literal);
        };

        @Test
        @DisplayName("IPv4 dotted quad: the address is the limiter part")
        void ipv4() {
            ClientIp ip = ClientIp.parse("203.0.113.7", noResolver);
            assertThat(ip.address()).isEqualTo("203.0.113.7");
            assertThat(ip.limiterPart()).isEqualTo("203.0.113.7");
            assertThat(ClientIp.parse("0.0.0.0", noResolver).address()).isEqualTo("0.0.0.0");
            assertThat(ClientIp.parse("255.255.255.255", noResolver).address()).isEqualTo("255.255.255.255");
        }

        @ParameterizedTest
        @ValueSource(strings = {"cafe", "deadbeef", "beef.cafe", "999.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4",
                "1.2.3.04", "localhost", "example.com", " 1.2.3.4", "1.2.3.4 ", "", "[::1]", "fe80::1%en0",
                "::1/64", "1.2.3.4:80x", ".:1", "..:1", ".1::"})
        @DisplayName("never resolved: names, short or long quads, leading zeros, brackets, zones")
        void rejectedWithoutResolving(String raw) {
            assertThatThrownBy(() -> ClientIp.parse(raw, noResolver)).isInstanceOf(InvalidInputException.class)
                    .hasMessage("clientIp is invalid");
        }

        @Test
        @DisplayName("null and over 45 characters rejected")
        void edges() {
            assertThatThrownBy(() -> ClientIp.parse(null)).isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> ClientIp.parse("1".repeat(46))).isInstanceOf(InvalidInputException.class);
        }

        @Test
        @DisplayName("IPv6: normalised address, the /64 as limiter part; two addresses of one /64 share it")
        void ipv6() {
            ClientIp a = ClientIp.parse("2001:DB8:0:1::5");
            ClientIp b = ClientIp.parse("2001:db8::1:aaaa:bbbb:cccc:dddd");
            assertThat(a.address()).isEqualTo("2001:db8:0:1:0:0:0:5");
            assertThat(a.limiterPart()).isEqualTo("20010db800000001/64");
            assertThat(b.limiterPart()).isEqualTo("20010db800000001/64");
            assertThat(ClientIp.parse("2001:db8:0:2::5").limiterPart()).isNotEqualTo(a.limiterPart());
        }

        @Test
        @DisplayName("IPv4-mapped IPv6 becomes IPv4")
        void mapped() {
            ClientIp ip = ClientIp.parse("::ffff:203.0.113.7");
            assertThat(ip.address()).isEqualTo("203.0.113.7");
            assertThat(ip.limiterPart()).isEqualTo("203.0.113.7");
        }

        @Test
        @DisplayName("an IPv6 literal the parser rejects is invalid; toString shows nothing")
        void badIpv6() {
            assertThatThrownBy(() -> ClientIp.parse(":::::")).isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> ClientIp.parse("1::2::3")).isInstanceOf(InvalidInputException.class);
            assertThatThrownBy(() -> ClientIp.parse("::1", literal -> {
                throw new UnknownHostException("x");
            })).isInstanceOf(InvalidInputException.class);
            assertThat(ClientIp.parse("203.0.113.7").toString()).doesNotContain("203");
        }
    }
}
