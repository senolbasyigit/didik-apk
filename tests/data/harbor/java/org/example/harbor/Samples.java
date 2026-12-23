package org.example.harbor;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.invoke.MethodHandle;
import java.util.function.IntBinaryOperator;

interface Greeter {
    default String greet(String name) {
        return "Hello, " + name;
    }

    static int answer() {
        return 42;
    }
}

/** Code chosen to reach many instruction formats. Nothing here is meant to be useful. */
@Samples.Note(value = "all kinds", numbers = {1, -2, 300000}, kind = Samples.Kind.SECOND, type = int[].class)
public class Samples implements Greeter {
    @Retention(RetentionPolicy.RUNTIME)
    @interface Note {
        String value();
        int[] numbers() default {};
        Kind kind() default Kind.FIRST;
        Class<?> type() default Object.class;
    }

    enum Kind { FIRST, SECOND }

    static final byte SMALL = -7;
    static final short SHORT = -3000;
    static final char LETTER = '\u0131';
    static final int NUMBER = 0x12345678;
    static final long WIDE = 0x1122334455667788L;
    static final float FRACTION = 1.5f;
    static final double PRECISE = -0.1;
    static final boolean YES = true;
    static final String TEXT = "tab\tnul\0emoji\uD83D\uDEA2lone\uD83D";

    volatile int counter;
    transient long total;
    int[] table = {10, 20, 30, 40, 50, 60};
    private final Object lock = new Object();

    static native int measure(long distance, double angle);

    long arithmetic(int a, long b, float c, double d) {
        long sum = a * 3L + (b ^ 0x7fffffff00000000L) - (b >>> 5);
        sum += (long) (c * 2.5f) + (long) (d / 1e300);
        sum -= a + 1000 + (a & 0xff) + (~a) + (a << 3) + (100 - a);
        return sum % 97;
    }

    int packed(int day) {
        switch (day) {
            case 1: return 10;
            case 2: return 25;
            case 3: return 31;
            case 4: return table.length;
            default: return -1;
        }
    }

    String sparse(int code) {
        switch (code) {
            case -500: return "minus";
            case 7: return "seven";
            case 100000: return "many";
            default: return TEXT;
        }
    }

    int guarded(String text, int[] out) {
        synchronized (lock) {
            try {
                out[0] = Integer.parseInt(text);
                counter++;
                return out[0];
            } catch (NumberFormatException e) {
                return e.getMessage().length();
            } catch (ArrayIndexOutOfBoundsException | NullPointerException e) {
                throw new IllegalStateException("no room", e);
            } finally {
                total += 1L;
            }
        }
    }

    static Object many(int a, int b, int c, int d, int e, int f, long g) {
        Object[] boxes = new Object[] {a, b, c, d, e, f, g};
        return many(f, e, d, c, b, a, -g) instanceof String ? boxes : null;
    }

    static int combine(IntBinaryOperator operator) {
        return operator.applyAsInt(6, 7);
    }

    static int captured(int bias) {
        return combine((x, y) -> x * y + bias);
    }

    static int exact(MethodHandle handle, String text) throws Throwable {
        return (int) handle.invokeExact(text, 5L);
    }

    @Deprecated
    protected static strictfp synchronized void varied(Object... values) {
        for (Object value : values) {
            if (value == null) continue;
            System.out.println(value);
        }
    }
}
