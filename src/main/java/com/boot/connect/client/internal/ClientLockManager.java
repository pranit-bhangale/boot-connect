package com.boot.connect.client.internal;

import org.springframework.stereotype.Component;

import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Virtual-thread-friendly striped {@link ReentrantLock} manager preventing concurrent
 * registration races for the same {@code client_id} while keeping distinct clients parallel.
 */
@Component
class ClientLockManager {

    private static final int STRIPE_COUNT = 256;
    private final ReentrantLock[] stripes = new ReentrantLock[STRIPE_COUNT];

    ClientLockManager() {
        for (int i = 0; i < STRIPE_COUNT; i++) {
            stripes[i] = new ReentrantLock();
        }
    }

    <T> T executeWithLock(String lockKey, Supplier<T> action) {
        ReentrantLock lock = stripes[Math.floorMod(lockKey.hashCode(), STRIPE_COUNT)];
        lock.lock();
        try {
            return action.get();
        } finally {
            lock.unlock();
        }
    }
}
