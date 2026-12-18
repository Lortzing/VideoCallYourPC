package com.lortzing.videocall;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

public final class RouteEndpointCheck {
    public static void main(String[] args) throws Exception {
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        int count = 0;
        String line;
        while ((line = input.readLine()) != null) {
            ++count;
            String[] row = line.split(" ");
            String actual;
            try {
                actual = PairedRouteStore.canonicalEndpoint(row[0]);
            } catch (PairedRouteStore.Failure rejected) {
                actual = "-";
            }
            if (row.length != 2 || !actual.equals(row[1])) {
                throw new AssertionError("Java endpoint mismatch at case " + count);
            }
        }
        if (count == 0) throw new AssertionError("No cases");
        System.out.println("Java endpoint cases passed: " + count);
    }
}
