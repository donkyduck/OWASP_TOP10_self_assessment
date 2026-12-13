package th.skillmap.learner;

import org.springframework.web.bind.annotation.*;
import java.security.MessageDigest;

@RestController
public class LearnerController {
    @GetMapping("/learners/{id}")
    public Learner get(@PathVariable Long id) {
        return repo.findById(id).orElseThrow();
    }

    @GetMapping("/learners/{id}/ok")
    public Learner getOk(@PathVariable Long id, Principal principal) {
        return repo.findByIdAndOwner(id, principal.getName()).orElseThrow();
    }

    public List<Learner> search(String name) throws Exception {
        return jdbc.query("SELECT * FROM learner WHERE name = '" + name + "'", mapper);
    }

    public byte[] hash(String s) throws Exception {
        return MessageDigest.getInstance("MD5").digest(s.getBytes());
    }
}
