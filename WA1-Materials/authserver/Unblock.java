/**
 * Account-management policy: a blocked account is reactivated only by the administrator, on the AS host.
 */
public class Unblock {
    public static void main(String[] args) throws Exception {
        
        if (args.length < 1) {
            System.out.println("Usage: java Unblock <email>");
            return;
        }
       
        String[] user = Common.findUser(args[0]);
        
        if (user == null) {
            System.out.println("Unknown user '" + args[0] + "'");
            return;
        }
        
        user[Common.STATUS] = "ACTIVE";
        user[Common.FAILED] = "0";
        Common.saveUser(user);
        System.out.println("User '" + args[0] + "' is ACTIVE again");
    }
}
