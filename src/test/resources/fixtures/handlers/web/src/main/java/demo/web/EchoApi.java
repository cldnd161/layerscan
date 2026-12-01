package demo.web;

import java.util.function.Supplier;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class EchoApi {

    @GetMapping(value = {"/api/echo"}, produces = {"application/json", "text/plain"})
    public String echo(String text) {
        Supplier<String> later = () -> {
            return text;
        };
        return text;
    }
}
