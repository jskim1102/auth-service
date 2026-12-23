package ai.deepi.auth.common.db;

import java.util.Set;
import java.util.function.Supplier;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/** 트랜잭션 경계와 재시도. 재시도마다 새 트랜잭션을 시작하므로 다른 트랜잭션 안에서 호출하지 않음 */
@Component
public class TransactionRunner {

    // deadlock_detected, serialization_failure
    private static final Set<String> RETRYABLE = Set.of("40P01", "40001");

    private final TransactionTemplate transaction;

    TransactionRunner(TransactionTemplate transaction) {
        this.transaction = transaction;
    }

    public <T> T run(Supplier<T> work) {
        return transaction.execute(status -> work.get());
    }

    /** 락 경쟁에서 져서 취소된 작업을 한 번 재시도 */
    public <T> T runRetryingDeadlock(Supplier<T> work) {
        try {
            return run(work);
        } catch (RuntimeException e) {
            String sqlState = DatabaseErrors.sqlState(e);
            if (sqlState == null || !RETRYABLE.contains(sqlState)) {
                throw e;
            }
            return run(work);
        }
    }
}
