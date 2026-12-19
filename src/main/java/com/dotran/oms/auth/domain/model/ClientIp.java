package com.dotran.oms.auth.domain.model;

import com.dotran.oms.auth.domain.exception.InvalidInputException;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.HexFormat;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * The address of the person signing in, as oms-gateway saw it (header {@code X-Oms-Client-Ip}; the gateway drops the
 * client's own copy). Parsed strictly and <b>never resolved</b>:
 * <ul>
 *   <li>IPv4: dotted quad only, each part 0..255 without a leading zero;</li>
 *   <li>IPv6: only when the value contains ':', starts with a hex digit or ':', and has nothing but hex digits, ':'
 *       and '.'; no zone ('%') or brackets.
 *       A literal with ':' is parsed by {@link InetAddress} without a DNS lookup. An IPv4-mapped address becomes
 *       IPv4.</li>
 * </ul>
 * {@link #limiterPart()} is what the sign-in counter keys on: the IPv4 address, or the IPv6 /64 (one subscriber gets a
 * whole /64). An address is personal data: it appears only in the audit log (BR-USR-12); {@link #toString()} shows
 * nothing.
 */
public final class ClientIp {

    /** Parses an address literal; the production one is {@link InetAddress#getByName}, called only on IPv6 literals. */
    @FunctionalInterface
    public interface LiteralParser {
        InetAddress parse(String literal) throws UnknownHostException;
    }

    private static final int MAX_LENGTH = 45;
    private static final String OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])";
    private static final Pattern IPV4 = Pattern.compile(OCTET + "(\\." + OCTET + "){3}");
    /** Starts with a hex digit or ':': otherwise {@code InetAddress} would treat it as a name and resolve it. */
    private static final Pattern IPV6_CHARS = Pattern.compile("[0-9a-fA-F:][0-9a-fA-F:.]*");

    private final String address;
    private final String limiterPart;

    private ClientIp(String address, String limiterPart) {
        this.address = address;
        this.limiterPart = limiterPart;
    }

    /** @throws InvalidInputException (field {@code clientIp}) when the value is not an address literal */
    public static ClientIp parse(String raw) {
        return parse(raw, InetAddress::getByName);
    }

    static ClientIp parse(String raw, LiteralParser parser) {
        if (raw == null || raw.isEmpty() || raw.length() > MAX_LENGTH) {
            throw invalid();
        }
        if (IPV4.matcher(raw).matches()) {
            return new ClientIp(raw, raw);
        }
        if (raw.indexOf(':') < 0 || !IPV6_CHARS.matcher(raw).matches()) {
            throw invalid();
        }
        InetAddress parsed;
        try {
            parsed = parser.parse(raw);
        } catch (UnknownHostException | RuntimeException e) {
            throw invalid();
        }
        if (parsed instanceof Inet4Address v4) {
            String text = v4.getHostAddress();
            return new ClientIp(text, text);
        }
        if (parsed instanceof Inet6Address v6) {
            byte[] bytes = v6.getAddress();
            String prefix = HexFormat.of().formatHex(bytes, 0, 8) + "/64";
            return new ClientIp(v6.getHostAddress(), prefix);
        }
        throw invalid();
    }

    private static InvalidInputException invalid() {
        return new InvalidInputException("clientIp");
    }

    /** The normalised address, for the audit log only. */
    public String address() {
        return address;
    }

    /** The IPv4 address or the IPv6 /64, for the sign-in counter key (hashed there, never stored as is). */
    public String limiterPart() {
        return limiterPart;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof ClientIp other && address.equals(other.address);
    }

    @Override
    public int hashCode() {
        return Objects.hash(address);
    }

    @Override
    public String toString() {
        return "";
    }
}
